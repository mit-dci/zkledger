package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"math/big"
	"time"

	"github.com/Nik-U/pbc"
	"github.com/gtank/ristretto255"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/pedersen"
	"opera-sim/internal/simnet"
	"opera-sim/internal/zk"
)

type seller struct {
	*actor
	idx     int
	bk      *SellerKey
	x       []int64
	pol     *Policy
	C       []*pbc.Element
	cScore  *pbc.Element
	S       int64
	ackRaw  []byte
	admRaw  []byte
	adm     *Admission
	sigma   []int
	pos     map[int]int
	entries map[int]*OfferEntry
	lastWon int // last round this seller won (LIN champion check)
	skew    time.Duration
	sample  *RoundSample // current round (LogSecrets)
}

func offerCtx(sid [16]byte, r uint32, idx int, pd [32]byte) []byte {
	var b [6]byte
	binary.BigEndian.PutUint32(b[:4], r)
	binary.BigEndian.PutUint16(b[4:], uint16(idx))
	h := Hash("OPERA/offer-ctx", sid[:], b[:], pd[:])
	return h[:]
}

func zkPolicy(p *Policy) *zk.OfferPolicy { return &zk.OfferPolicy{W: p.W, M: p.M, Br: p.Br} }

func runSeller(env *Env, a *simnet.Activity, idx int) {
	s := &seller{actor: newActor(env, a, SellerID(idx)), idx: idx, bk: env.Setup.Keys[idx], x: env.X[idx], lastWon: -1}
	if env.Cfg.SkewMax > 0 {
		s.skew = time.Duration((env.Rng.Float64()*2 - 1) * float64(env.Cfg.SkewMax))
	}
	s.run(s.main)
}

func (s *seller) cfg() *Config { return s.env.Cfg }

func (s *seller) main() {
	cfg := s.cfg()
	e := s.recv(ofType(MsgCFO, 0, IDAuctioneer), 0, IDAuctioneer, "offer", 0)
	_, body := s.open(e, "offer")
	// The CFO carries the buyer's signed request: policy equivocation by
	// the auctioneer (A21) breaks the buyer's signature.
	r := codec.NewReader(body)
	inner := r.Var(1 << 20)
	if r.Done() != nil {
		s.abort("offer", "cfo encoding", IDAuctioneer, 0)
	}
	hb, req, err := Open(inner, s.env.Setup.Pub)
	if err != nil || hb.From != IDBuyer || hb.Type != MsgRequest || hb.Sid != s.env.Sid {
		s.abort("offer", "policy: buyer signature", IDAuctioneer, 0)
	}
	rr := codec.NewReader(req)
	pol, err := DecodePolicy(rr.Var(1 << 16))
	deadline := time.Duration(rr.U64())
	if err != nil || rr.Done() != nil {
		s.abort("offer", "policy encoding", IDBuyer, 0)
	}
	s.pol = pol
	if s.a.Now()+s.skew > deadline {
		return // the seller believes the submission window closed (clock skew)
	}
	if cfg.Version.Family == FamV0 {
		s.offerV0()
	} else {
		s.offer()
	}
	// Acknowledgement, then admission.
	ack := s.recv(ofType(MsgOfferAck, 0, IDAuctioneer), cfg.OfferWindow+cfg.Timeout, IDAuctioneer, "offer", 0)
	s.ackRaw = ack.Data
	s.open(ack, "offer")
	e = s.recv(ofType(MsgAdmission, 0, IDAuctioneer), 0, IDAuctioneer, "admission", 0)
	s.a.Compute("seller.admission_check", 0, func() { s.checkAdmission(e) })
	if _, ok := s.entries[s.idx]; !ok {
		return // not admitted (the complaint path returns earlier)
	}
	for {
		e := s.recv(anyOf(ofType(MsgRoundStart, -1, IDAuctioneer), ofType(MsgRoundResult, -1, IDAuctioneer), ofType(MsgDone, 0, IDAuctioneer)), 0, IDAuctioneer, "round", 0)
		switch e.Type {
		case MsgDone:
			return
		case MsgRoundResult:
			_, b := s.open(e, "round")
			rb := codec.NewReader(b)
			rb.U8()
			w := int(rb.U16())
			if w == s.idx {
				s.lastWon = e.Round
			}
		case MsgRoundStart:
			s.round(e)
		}
	}
}

// ---------------------------------------------------------------------
// Offers.

func (s *seller) offerV0() {
	var w codec.Writer
	pd := s.pol.Digest()
	w.Raw(pd[:])
	w.Raw(s.env.Sid[:])
	for _, v := range s.x {
		w.I64(v)
	}
	oh := Hash("OPERA/offer", w.B)
	w.Raw(signStmt(s, oh, pd))
	s.send(IDAuctioneer, MsgOffer, 0, w.B)
}

func signStmt(s *seller, oh, pd [32]byte) []byte {
	return ed25519.Sign(s.actor.key, OfferStmt(s.env.Sid, s.env.R, uint16(s.idx), pd, oh))
}

// buildOffer encrypts the attributes and proves π_off. It returns the
// body without the statement signature and the offer hash.
func (s *seller) buildOffer(x []int64, sid [16]byte) ([]byte, [32]byte) {
	pk := s.bk.PK
	pd := s.pol.Digest()
	ctx := offerCtx(sid, s.env.R, s.idx, pd)
	var C []*pbc.Element
	var pf *zk.OfferProof
	C, _, pf = zk.ProveOffer(pk, zkPolicy(s.pol), x, ctx, s.opts)
	f := s.env.Fault
	if f.Is(s.id, "A05") { // ciphertext altered after the proof
		C[0] = pk.Mul(C[0], pk.G)
		s.env.markInjected(s.a.Now(), "C_1 multiplied by g after proving")
	}
	var w codec.Writer
	w.Raw(pd[:])
	w.Raw(s.env.Sid[:])
	for j, c := range C {
		if j == 0 && f.Is(s.id, "A06") { // element outside the order-N subgroup
			w.Raw(pk.RandomCurvePoint())
			s.env.markInjected(s.a.Now(), "C_1 replaced by a curve point outside the subgroup")
			continue
		}
		w.Raw(pk.EncodeG1(c))
	}
	pf.Encode(&w, pk)
	s.C = C
	s.cScore = zk.ScoreCipher(pk, s.pol.W, C)
	return w.B, Hash("OPERA/offer", w.B)
}

func (s *seller) offer() {
	f := s.env.Fault
	x := append([]int64(nil), s.x...)
	sid := s.env.Sid
	switch {
	case f.Is(s.id, "A03"):
		x[0] = s.pol.M[0] + 1
		s.env.markInjected(s.a.Now(), "x_1 = M_1 + 1")
	case f.Is(s.id, "A04"):
		copy(x, s.pol.M) // in range per attribute, sum W_j M_j > B_r under the slack policy
		s.env.markInjected(s.a.Now(), "S > B_r with in-range attributes")
	case f.Is(s.id, "A18"):
		sid[0] ^= 0xff // proof made for another session, replayed here
		s.env.markInjected(s.a.Now(), "offer proof bound to another session")
	}
	pd := s.pol.Digest()
	var body []byte
	s.a.Compute("offer.gen", 0, func() {
		var oh [32]byte
		body, oh = s.buildOffer(x, sid)
		body = append(body, signStmt(s, oh, pd)...)
	})
	s.S = s.pol.Score(x)
	if f.Is(s.id, "A29") {
		s.flood(body)
	}
	if f.Is(s.id, "A28") && f.Variant == 0 {
		s.fuzzSend(IDAuctioneer, MsgOffer, 0, body)
		return
	}
	if f.Is(s.id, "A26") { // a second, different valid offer right after the first
		x2 := append([]int64(nil), s.x...)
		for j := range x2 {
			x2[j] = s.pol.M[j]
		}
		var body2 []byte
		s.a.Compute("attack.second_offer", 0, func() {
			b, oh := s.buildOffer(x2, s.env.Sid)
			body2 = append(b, signStmt(s, oh, pd)...)
			s.restoreFirst(body) // keep the first offer's ciphertexts for the rounds
		})
		s.send(IDAuctioneer, MsgOffer, 0, body)
		s.env.markInjected(s.a.Now(), "second offer after the first")
		s.send(IDAuctioneer, MsgOffer, 0, body2)
		return
	}
	s.send(IDAuctioneer, MsgOffer, 0, body)
}

func (s *seller) restoreFirst(body []byte) {
	pk := s.bk.PK
	r := codec.NewReader(body)
	r.Raw(32 + 16)
	C := make([]*pbc.Element, s.pol.D)
	for j := range C {
		C[j], _ = pk.DecodeG1(r.Raw(pk.G1Len()), bgn.MemberNone)
	}
	s.C = C
	s.cScore = zk.ScoreCipher(pk, s.pol.W, C)
}

// flood sends FloodCount invalid offers before the valid one (A29).
func (s *seller) flood(valid []byte) {
	cfg := s.cfg()
	pd := s.pol.Digest()
	s.env.markInjected(s.a.Now(), "invalid-offer flood")
	for n := 0; n < cfg.FloodCount; n++ {
		var b []byte
		d := s.a.Compute("attack.flood_gen", n, func() {
			if cfg.FloodCheap {
				b = make([]byte, len(valid))
				s.env.Rng.Read(b)
				copy(b[32:48], s.env.Sid[:])
				copy(b[:32], pd[:])
				return
			}
			// Near-valid: flip one bit of the last response of the score
			// proof, so the verifier does all the work before rejecting.
			b = append([]byte(nil), valid[:len(valid)-SigLen]...)
			pos := len(b) - 1 - n%16
			b[pos] ^= 1
			b = append(b, signStmt(s, Hash("OPERA/offer", b), pd)...)
		})
		s.env.lock(func(r *Result) { r.InvalidSent++; r.AttackerCPU += d })
		s.send(IDAuctioneer, MsgOffer, 0, b)
	}
}

// fuzzSend sends a corrupted message (A28): half of the time the signed
// message is corrupted after signing, otherwise the body is corrupted and
// then signed (so only the decoder or verifier can catch it).
func (s *seller) fuzzSend(to simnet.PartyID, typ uint8, round int, body []byte) {
	s.env.markInjected(s.a.Now(), "fuzzed "+TypeName(typ))
	rng := s.env.Rng
	if rng.Intn(2) == 0 {
		data := s.seal(typ, to, round, body)
		if rng.Intn(3) == 0 {
			data = data[:rng.Intn(len(data))]
		} else {
			p := rng.Intn(len(data))
			data[p] ^= byte(1 + rng.Intn(255))
		}
		s.sendRaw(to, typ, round, data)
		return
	}
	b := append([]byte(nil), body...)
	switch rng.Intn(3) {
	case 0:
		if len(b) > 1 {
			b = b[:rng.Intn(len(b))]
		}
	case 1:
		b = append(b, byte(rng.Intn(256)))
	default:
		if len(b) > 0 {
			p := rng.Intn(len(b))
			b[p] ^= byte(1 + rng.Intn(255))
		}
	}
	s.send(to, typ, round, b)
}

// ---------------------------------------------------------------------
// Admission.

func (s *seller) checkAdmission(e *simnet.Envelope) {
	_, body := s.open(e, "admission")
	r := codec.NewReader(body)
	adm := DecodeAdmission(r, 1<<12)
	if adm == nil || r.Done() != nil {
		s.abort("admission", "admission encoding", IDAuctioneer, 0)
	}
	if !adm.VerifySig(s.env.Setup.Pub(IDAuctioneer)) {
		s.abort("admission", "admission signature", IDAuctioneer, 0)
	}
	if adm.CAdm != CAdmOf(adm.Entries) || adm.Aid != AidOf(s.env.Sid, s.env.R, adm.CAdm) {
		s.abort("admission", "aid/c_adm", IDAuctioneer, 0)
	}
	if adm.Beacon != Beacon(s.env.Sid, s.env.R) {
		s.abort("admission", "beacon", IDAuctioneer, 0)
	}
	ids := make([]int, len(adm.Entries))
	s.entries = map[int]*OfferEntry{}
	for n := range adm.Entries {
		ids[n] = int(adm.Entries[n].Seller)
		s.entries[ids[n]] = &adm.Entries[n]
	}
	sigma := Order(adm.Beacon, adm.Aid, ids)
	if len(sigma) != len(adm.Sigma) {
		s.abort("admission", "order not derived from the beacon", IDAuctioneer, 0)
	}
	s.pos = map[int]int{}
	for n := range sigma {
		if int(adm.Sigma[n]) != sigma[n] {
			s.abort("admission", "order not derived from the beacon", IDAuctioneer, 0)
		}
		s.pos[sigma[n]] = n
	}
	s.sigma, s.adm, s.admRaw = sigma, adm, e.Data
	if _, ok := s.entries[s.idx]; !ok && s.ackRaw != nil {
		// Accepted (acknowledged) but not admitted: complain to the buyer.
		var w codec.Writer
		w.Var(s.ackRaw)
		w.Var(s.admRaw)
		s.send(IDBuyer, MsgComplaint, 0, w.B)
		panic(stopSignal{})
	}
}

// ---------------------------------------------------------------------
// Rounds.

func (s *seller) round(e *simnet.Envelope) {
	cfg := s.cfg()
	_, body := s.open(e, "round")
	r := codec.NewReader(body)
	ctx := decodeRoundCtx(r)
	t := int(ctx.T)
	if r.Err != nil || ctx.Sid != s.env.Sid || ctx.R != s.env.R || ctx.Aid != s.adm.Aid || int(ctx.T) != e.Round {
		s.abort("round", "round context", IDAuctioneer, t)
	}
	me, opp := int(ctx.I), int(ctx.J)
	if me != s.idx {
		me, opp = opp, me
	}
	if me != s.idx || s.entries[opp] == nil || opp == me {
		s.abort("round", "round pair", IDAuctioneer, t)
	}
	s.checkOrder(ctx)
	if cfg.LogSecrets {
		s.sample = &RoundSample{Round: t, Seller: s.idx, Family: cfg.Version.Family.String(), S: s.S, V: s.S, RoundStart: s.a.Now()}
	}
	f := s.env.Fault
	if f != nil && f.Aborters[s.idx] || f.Is(s.id, "A17") {
		s.env.markInjected(s.a.Now(), "seller stops responding")
		panic(stopSignal{})
	}
	if cfg.RestartProb > 0 && s.env.Rng.Float64() < cfg.RestartProb {
		s.a.Sleep(cfg.RestartDelay) // process restart between rounds
	}
	var csMe, csOpp *pbc.Element
	if cfg.Version.Family == FamV2 || cfg.Version.Family == FamV3 {
		pkI, pkJ := s.env.Setup.Keys[ctx.I].PK, s.env.Setup.Keys[ctx.J].PK
		bi := r.Raw(pkI.G1Len())
		bj := r.Raw(pkJ.G1Len())
		if r.Done() != nil {
			s.abort("round", "round start encoding", IDAuctioneer, t)
		}
		hi, hj := Hash("OPERA/score", bi), Hash("OPERA/score", bj)
		if hi != s.entries[int(ctx.I)].ScoreHash || hj != s.entries[int(ctx.J)].ScoreHash {
			s.abort("round", "score ciphertext not the admitted one", IDAuctioneer, t)
		}
		oppBytes := bj
		if me != int(ctx.I) {
			oppBytes = bi
		}
		csMe = s.cScore
		var err error
		s.a.Compute("round.decode_opponent", t, func() {
			// Already membership-checked by the auctioneer and bound by the
			// admitted score hash; the curve check suffices here.
			csOpp, err = s.env.Setup.Keys[opp].PK.DecodeG1(oppBytes, bgn.MemberCurve)
		})
		if err != nil {
			s.abort("round", "score ciphertext encoding", IDAuctioneer, t)
		}
	}
	switch cfg.Version.Family {
	case FamV1:
		s.commitDirect(ctx, s.S, t)
	case FamV3:
		s.roundV3(ctx, t)
	case FamV2:
		s.roundV2(ctx, me, opp, csMe, csOpp, t)
	}
}

// checkOrder verifies that the auctioneer schedules this seller as σ and
// the outcomes dictate (A16).
func (s *seller) checkOrder(ctx RoundCtx) {
	t := int(ctx.T)
	if s.cfg().Tournament == "LIN" {
		if int(ctx.J) == s.idx && s.pos[s.idx] != t {
			s.abort("round", "challenger out of σ order", IDAuctioneer, t)
		}
		if int(ctx.I) == s.idx && !(t == 1 && s.pos[s.idx] == 0) && s.lastWon != t-1 {
			s.abort("round", "champion out of σ order", IDAuctioneer, t)
		}
		return
	}
	// Bracket: level-one pairs follow σ.
	if n := len(s.sigma) / 2; t <= n {
		if s.sigma[2*(t-1)] != int(ctx.I) || s.sigma[2*(t-1)+1] != int(ctx.J) {
			s.abort("round", "bracket pair out of σ order", IDAuctioneer, t)
		}
	}
}

func (s *seller) sendDelayed(to simnet.PartyID, typ uint8, round int, body []byte) {
	f := s.env.Fault
	if f.Is(s.id, "A30") {
		s.env.markInjected(s.a.Now(), "delay below the timeout")
		s.a.Sleep(time.Duration(0.9 * float64(s.cfg().Timeout)))
	}
	if f.Is(s.id, "A28") && f.Variant == int(typ) && f.TargetRound <= round {
		s.fuzzSend(to, typ, round, body)
		return
	}
	s.send(to, typ, round, body)
}

// commitDirect commits to v (V1: the plaintext score) and sends the
// opening to the comparison functionality.
func (s *seller) commitDirect(ctx RoundCtx, v int64, t int) {
	var com *ristretto255.Element
	var om *ristretto255.Scalar
	s.a.Compute("round.commit", t, func() {
		om = pedersen.RandScalar()
		com = pedersen.CommitInt(v, om)
	})
	s.sendCommit(com, v, om, t)
}

func (s *seller) sendCommit(com *ristretto255.Element, v int64, om *ristretto255.Scalar, t int) {
	f := s.env.Fault
	if f.Is(s.id, "A24") && s.S < s.pol.Br/2 {
		s.env.markInjected(s.a.Now(), "selective abort before the comparison")
		panic(stopSignal{})
	}
	open := v
	if f.Is(s.id, "A27") {
		open = v + 1
		s.env.markInjected(s.a.Now(), "opening differs from the commitment")
	}
	var w codec.Writer
	w.Raw(com.Encode(nil))
	w.I64(open)
	w.Raw(om.Encode(nil))
	s.sendDelayed(IDComparator, MsgCommit, t, w.B)
	if sm := s.sample; sm != nil {
		sm.CommitOffset = s.a.Now() - sm.RoundStart
		s.env.lock(func(r *Result) { r.Samples = append(r.Samples, *sm) })
		s.sample = nil
	}
}

func (s *seller) roundV3(ctx RoundCtx, t int) {
	sk := s.bk.SK
	pk := sk.PK
	var Y *pbc.Element
	s.a.Compute("round.pairing", t, func() { Y = zk.ScoreValue(pk, s.cScore) })
	var v int64
	var ok bool
	s.extract(Y, s.cfg().Br, t, &v, &ok)
	if !ok {
		s.abort("round", "extraction out of range", s.id, t)
	}
	s.commitBound(ctx, Y, v, s.cfg().Br, t)
}

func (s *seller) extract(Y *pbc.Element, bound int64, t int, v *int64, ok *bool) {
	sk := s.bk.SK
	var steps int64
	d := s.a.Compute("round.extract", t, func() {
		*v, steps, *ok = sk.PK.BSGS(bound).Solve(sk.PK.Exp(Y, sk.Q1), s.cfg().ConstTimeBSGS)
	})
	if sm := s.sample; sm != nil {
		sm.V, sm.Extract, sm.Steps = *v, d, steps
	}
	if s.cfg().LogSecrets {
		s.a.Value("secret.v", t, float64(*v), "")
		s.a.Value("secret.S", t, float64(s.S), "")
		s.a.Value("secret.extract_ns", t, float64(d), "")
		s.a.Value("secret.bsgs_steps", t, float64(steps), "")
	}
}

// commitBound commits to v and proves π_in for Y.
func (s *seller) commitBound(ctx RoundCtx, Y *pbc.Element, v, bound int64, t int) {
	f := s.env.Fault
	sk := s.bk.SK
	cv := v
	if f.Is(s.id, "A11") {
		cv = v + 1
		s.env.markInjected(s.a.Now(), "commitment to v+1 with an input proof")
	}
	var com *ristretto255.Element
	var om *ristretto255.Scalar
	s.a.Compute("round.commit", t, func() {
		om = pedersen.RandScalar()
		com = pedersen.CommitInt(cv, om)
	})
	var pb []byte
	if !s.cfg().Version.NoIn {
		s.a.Compute("round.inproof_gen", t, func() {
			pf := zk.ProveInput(sk, Y, com, cv, om, bound, ctx.ProofCtx(s.idx))
			var w codec.Writer
			pf.Encode(&w, sk.PK, bound)
			pb = w.B
		})
	}
	s.sendCommit(com, cv, om, t)
	if pb != nil {
		s.sendDelayed(IDComparator, MsgInProof, t, pb)
	}
}

func (s *seller) roundV2(ctx RoundCtx, me, opp int, csMe, csOpp *pbc.Element, t int) {
	cfg := s.cfg()
	f := s.env.Fault
	sk := s.bk.SK
	pk := sk.PK
	pkOpp := s.env.Setup.Keys[opp].PK
	amax, emax := cfg.Amax, cfg.Emax
	alpha := 1 + s.env.Rng.Int63n(amax)
	beta := s.env.Rng.Int63n(emax + 1)
	pctx := ctx.ProofCtx(s.idx)
	switch {
	case f.Is(s.id, "A08"):
		alpha = 0
		s.env.markInjected(s.a.Now(), "alpha = 0")
	case f.Is(s.id, "A09"):
		beta = emax + 5
		s.env.markInjected(s.a.Now(), "beta > E_max")
	case f.Is(s.id, "A19"):
		other := ctx
		other.Sid[0] ^= 0xff
		pctx = other.ProofCtx(s.idx)
		s.env.markInjected(s.a.Now(), "token transcript from another session")
	}
	var tk *zk.Token
	var tsec *zk.TokenSecret
	var tokBody []byte
	s.a.Compute("round.token_gen", t, func() {
		base := csMe
		if f.Is(s.id, "A07") { // substitute a fresh encryption of a higher score
			base, _ = pk.EncRand(big.NewInt(cfg.Br))
			s.env.markInjected(s.a.Now(), "token re-randomises a substituted score")
		}
		tk, tsec = zk.MakeToken(pk, base, alpha, beta)
		var w codec.Writer
		tk.Encode(&w, pk)
		if !cfg.Version.NoTok {
			zk.ProveToken(pk, base, tk, tsec, amax, emax, pctx, s.opts).Encode(&w, pk)
		}
		tokBody = w.B
	})
	var xkBody []byte
	s.a.Compute("round.crosskey_gen", t, func() {
		a := tsec.Alpha
		if f.Is(s.id, "A10") {
			a = new(big.Int).Add(a, big.NewInt(1))
			s.env.markInjected(s.a.Now(), "cross-key encrypts alpha+1")
		}
		xk, xs := zk.MakeCrossKey(pkOpp, a, tsec.Beta)
		var w codec.Writer
		xk.Encode(&w, pkOpp)
		if !cfg.Version.NoXK {
			zk.ProveCrossKey(pk, pkOpp, tk, tsec, xk, xs, amax, emax, pctx, s.opts).Encode(&w, pk, pkOpp, amax, emax)
		}
		xkBody = w.B
	})
	if f.Is(s.id, "A20") {
		s.badSequence(tokBody, t)
	}
	s.sendDelayed(IDAuctioneer, MsgToken, t, tokBody)
	s.sendDelayed(IDAuctioneer, MsgCrossKey, t, xkBody)

	// Opponent's token and cross-key, relayed by the auctioneer.
	eT := s.recv(relayed(MsgToken, t, SellerID(opp)), cfg.RelayTimeout(), IDAuctioneer, "round", t)
	eX := s.recv(relayed(MsgCrossKey, t, SellerID(opp)), cfg.RelayTimeout(), IDAuctioneer, "round", t)
	var oppTok *zk.Token
	s.a.Compute("round.token_verify", t, func() {
		h, b := s.open(eT, "round")
		r := codec.NewReader(b)
		oppTok = zk.DecodeToken(r, pkOpp, s.opts)
		if cfg.Version.NoTok {
			if r.Done() != nil || oppTok == nil {
				s.abort("round", "token encoding", h.From, t)
			}
			return
		}
		pf := zk.DecodeTokenProof(r, pkOpp, amax, emax, s.opts)
		if oppTok == nil || pf == nil || r.Done() != nil {
			s.abort("round", "token encoding/membership", h.From, t)
		}
		if err := zk.VerifyToken(pkOpp, csOpp, oppTok, amax, emax, ctx.ProofCtx(opp), pf, s.opts); err != nil {
			s.abort("round", "pi_tok: "+err.Error(), h.From, t)
		}
	})
	var xkIn *zk.CrossKey
	s.a.Compute("round.crosskey_verify", t, func() {
		h, b := s.open(eX, "round")
		r := codec.NewReader(b)
		xkIn = zk.DecodeCrossKey(r, pk, s.opts)
		if cfg.Version.NoXK {
			if r.Done() != nil || xkIn == nil {
				s.abort("round", "cross-key encoding", h.From, t)
			}
			return
		}
		pf := zk.DecodeCrossKeyProof(r, pkOpp, pk, amax, emax)
		if xkIn == nil || pf == nil || r.Done() != nil {
			s.abort("round", "cross-key encoding/membership", h.From, t)
		}
		if err := zk.VerifyCrossKey(pkOpp, pk, oppTok, xkIn, amax, emax, ctx.ProofCtx(opp), pf, s.opts); err != nil {
			s.abort("round", "pi_xk: "+err.Error(), h.From, t)
		}
	})
	var Y *pbc.Element
	s.a.Compute("round.pairing", t, func() { Y = zk.RoundValue(pk, tk, xkIn) })
	var v int64
	var ok bool
	s.extract(Y, cfg.VBound(), t, &v, &ok)
	if !ok {
		s.abort("round", "extraction out of range", SellerID(opp), t)
	}
	s.commitBound(ctx, Y, v, cfg.VBound(), t)
}

// badSequence injects A20: a duplicated, early (wrong-round) or truncated
// token message.
func (s *seller) badSequence(body []byte, t int) {
	switch s.env.Fault.Variant % 3 {
	case 0:
		s.env.markInjected(s.a.Now(), "duplicated token")
		s.send(IDAuctioneer, MsgToken, t, body)
	case 1:
		s.env.markInjected(s.a.Now(), "token tagged for the next round")
		data := s.seal(MsgToken, IDAuctioneer, t+1, body)
		s.sendRaw(IDAuctioneer, MsgToken, t, data)
	case 2:
		s.env.markInjected(s.a.Now(), "truncated token")
		data := s.seal(MsgToken, IDAuctioneer, t, body)
		s.sendRaw(IDAuctioneer, MsgToken, t, data[:len(data)/2])
	}
}
