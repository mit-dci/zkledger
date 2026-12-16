package protocol

import (
	"fmt"
	"math/big"

	"github.com/Nik-U/pbc"
	"github.com/gtank/ristretto255"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/pedersen"
	"opera-sim/internal/simnet"
	"opera-sim/internal/zk"
)

// comparator hosts the comparison functionality F_cmp^bind: it checks the
// input binding (π_in against the recomputed round value), the openings,
// computes γ with the tie rule and issues the receipt with evidence χ.
type comparator struct {
	*actor
}

func runComparator(env *Env, a *simnet.Activity) {
	x := &comparator{actor: newActor(env, a, IDComparator)}
	x.run(x.main)
}

func (x *comparator) main() {
	bkt := x.env.Cfg.Tournament == "BKT"
	for {
		e := x.recv(anyOf(ofType(MsgRoundStart, -1, IDAuctioneer), ofType(MsgDone, 0, IDAuctioneer), ofType(MsgAdmission, 0, IDAuctioneer)), 0, IDAuctioneer, "round", 0)
		switch e.Type {
		case MsgDone:
			return
		case MsgAdmission:
			continue
		}
		if bkt {
			e := e
			x.a.Fork(func(c *simnet.Activity) {
				cx := &comparator{actor: x.actor.child(c)}
				cx.run(func() { cx.round(e) })
			})
			continue
		}
		x.round(e)
	}
}

type side struct {
	idx    int
	pk     *bgn.PublicKey
	cs     []byte
	tok    []byte // sealed token message (V2)
	xk     []byte // sealed cross-key message from the other side (V2)
	commit *simnet.Envelope
	inpf   *simnet.Envelope
	com    *ristretto255.Element
	v      int64
	om     *ristretto255.Scalar
	Y      *pbc.Element
}

func (x *comparator) round(e *simnet.Envelope) {
	cfg := x.env.Cfg
	fam := cfg.Version.Family
	_, body := x.open(e, "round")
	r := codec.NewReader(body)
	ctx := decodeRoundCtx(r)
	t := int(ctx.T)
	sd := [2]*side{{idx: int(ctx.I)}, {idx: int(ctx.J)}}
	for _, s := range sd {
		if s.idx >= len(x.env.Setup.Keys) {
			x.abort("round", "round pair", IDAuctioneer, t)
		}
		if fam != FamV0 {
			s.pk = x.env.Setup.Keys[s.idx].PK
		}
	}
	if fam == FamV2 || fam == FamV3 {
		sd[0].cs = r.Raw(sd[0].pk.G1Len())
		sd[1].cs = r.Raw(sd[1].pk.G1Len())
	}
	if r.Done() != nil {
		x.abort("round", "round start encoding", IDAuctioneer, t)
	}
	binding := fam == FamV3 || (fam == FamV2 && !cfg.Version.NoIn)
	if fam == FamV2 && binding {
		for k, s := range sd {
			s.tok = x.recv(relayed(MsgToken, t, SellerID(s.idx)), cfg.RelayTimeout(), IDAuctioneer, "round", t).Data
			sd[1-k].xk = x.recv(relayed(MsgCrossKey, t, SellerID(s.idx)), cfg.RelayTimeout(), IDAuctioneer, "round", t).Data
		}
	}
	for _, s := range sd {
		s.commit = x.recv(ofType(MsgCommit, t, SellerID(s.idx)), cfg.Timeout, SellerID(s.idx), "round", t)
		if binding {
			s.inpf = x.recv(ofType(MsgInProof, t, SellerID(s.idx)), cfg.Timeout, SellerID(s.idx), "round", t)
		}
	}
	// Openings first (cheap), then the input binding.
	for _, s := range sd {
		_, b := x.open(s.commit, "round")
		rr := codec.NewReader(b)
		cb, vb, ob := rr.Raw(32), rr.I64(), rr.Raw(32)
		if rr.Done() != nil {
			x.abort("round", "commit encoding", SellerID(s.idx), t)
		}
		var err error
		if s.com, err = pedersen.DecodePoint(cb); err != nil {
			x.abort("round", "commit encoding", SellerID(s.idx), t)
		}
		if s.om, err = pedersen.DecodeScalar(ob); err != nil {
			x.abort("round", "opening encoding", SellerID(s.idx), t)
		}
		s.v = vb
	}
	vBound := cfg.VBound()
	if binding {
		errs := make([]error, 2)
		x.a.Compute("round.inproof_verify", t, func() {
			x.a.Do(2, func(k int) { errs[k] = x.verifyBinding(sd[k], sd[1-k], ctx, vBound) })
		})
		for k, err := range errs {
			if err != nil {
				x.abort("round", err.Error(), SellerID(sd[k].idx), t)
			}
		}
	}
	var gamma uint8
	x.a.Compute("round.compare", t, func() {
		for _, s := range sd {
			if s.v < 0 || s.v > vBound || !pedersen.Equal(s.com, pedersen.CommitInt(s.v, s.om)) {
				x.abort("round", "opening check", SellerID(s.idx), t)
			}
		}
		if Beats(sd[0].v, sd[1].v, sd[0].idx, sd[1].idx) {
			gamma = 1
		}
	})
	if x.env.Fault.Is(x.id, "A12") {
		gamma ^= 1
		x.env.markInjected(x.a.Now(), "comparison result flipped")
	}
	if cfg.LogSecrets {
		x.env.lock(func(res *Result) { res.V = append(res.V, [2]int64{sd[0].v, sd[1].v}) })
		x.a.Value("secret.v_i", t, float64(sd[0].v), "")
		x.a.Value("secret.v_j", t, float64(sd[1].v), "")
	}
	var out []byte
	x.a.Compute("round.receipt_gen", t, func() {
		st := x.statement(ctx, sd)
		rc := &Receipt{Ctx: ctx, StHash: st, Gamma: gamma, ComI: comBytes(sd[0].com), ComJ: comBytes(sd[1].com), W: cfg.Width()}
		win, lose := sd[0], sd[1]
		if gamma == 0 {
			win, lose = sd[1], sd[0]
		}
		rc.TieOff = uint8(TieOffset(win.idx, lose.idx))
		rc.Link = LinkHash(&ctx, st, gamma)
		if !cfg.Version.Ideal {
			delta := big.NewInt(win.v - lose.v - int64(rc.TieOff))
			rho := ristretto255.NewScalar().Subtract(win.om, lose.om)
			P := zk.ChiStatement(win.com, lose.com, int64(rc.TieOff))
			rc.Chi = zk.ProveChi(P, delta, rho, cfg.Width(), ChiCtx(&ctx, st), x.opts)
		}
		rc.Sign(x.key)
		out = rc.Encode()
	})
	x.send(IDAuctioneer, MsgReceipt, t, out)
}

// statement hashes st = (ctx, Y_i, Y_j, com_i, com_j).
func (x *comparator) statement(ctx RoundCtx, sd [2]*side) [32]byte {
	parts := [][]byte{ctx.Bytes()}
	for _, s := range sd {
		if s.Y != nil {
			parts = append(parts, s.pk.EncodeGT(s.Y))
		}
		parts = append(parts, s.com.Encode(nil))
	}
	return Hash("OPERA/st", parts...)
}

// verifyBinding recomputes Y for side s and checks π_in. It runs inside a
// parallel task and returns an error instead of aborting.
func (x *comparator) verifyBinding(s, other *side, ctx RoundCtx, vBound int64) error {
	cfg := x.env.Cfg
	pub := x.env.Setup.Pub
	opts := &zk.Opts{Member: bgn.MemberCurve} // elements already checked by the opponent
	switch cfg.Version.Family {
	case FamV2:
		_, tb, err := Open(s.tok, pub)
		if err != nil {
			return fmt.Errorf("token signature")
		}
		tk := zk.DecodeToken(codec.NewReader(tb), s.pk, opts)
		_, xb, err := Open(s.xk, pub)
		if err != nil {
			return fmt.Errorf("cross-key signature")
		}
		xk := zk.DecodeCrossKey(codec.NewReader(xb), s.pk, opts)
		if tk == nil || xk == nil {
			return fmt.Errorf("token/cross-key encoding")
		}
		s.Y = zk.RoundValue(s.pk, tk, xk)
	case FamV3:
		cs, err := s.pk.DecodeG1(s.cs, bgn.MemberCurve)
		if err != nil {
			return fmt.Errorf("score ciphertext")
		}
		s.Y = zk.ScoreValue(s.pk, cs)
	}
	_, pb, err := Open(s.inpf.Data, pub)
	if err != nil {
		return fmt.Errorf("input proof signature")
	}
	r := codec.NewReader(pb)
	pf := zk.DecodeInputProof(r, s.pk, vBound)
	if pf == nil || r.Done() != nil {
		return fmt.Errorf("input proof encoding")
	}
	if err := zk.VerifyInput(s.pk, s.Y, s.com, vBound, ctx.ProofCtx(s.idx), pf); err != nil {
		return fmt.Errorf("pi_in: %v", err)
	}
	return nil
}
