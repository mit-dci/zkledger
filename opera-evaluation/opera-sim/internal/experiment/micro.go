package experiment

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/Nik-U/pbc"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/metrics"
	"opera-sim/internal/pedersen"
	"opera-sim/internal/protocol"
	"opera-sim/internal/simnet"
	"opera-sim/internal/stats"
	"opera-sim/internal/zk"
)

type pbcElem = pbc.Element

// bench measures fn n times (thread CPU) and writes one micro row per
// iteration plus a summary line (median ms).
func (e *Env) bench(p Plan, sink *metrics.Sink, name string, n int, size int, fn func()) time.Duration {
	lab := e.Labels(p)
	var xs []float64
	for i := 0; i < n; i++ {
		d := simnet.Measure(fn)
		xs = append(xs, float64(d)/1e6)
		sink.Write(metrics.Row{Labels: lab, Party: "micro", Role: "micro", Kind: "micro", Name: "micro." + name, Round: i,
			Wall: int64(d), CPUUser: int64(d), Value: float64(size), HasValue: size > 0})
	}
	lo, hi := stats.BootstrapCI(xs, stats.Median, 1000, 0.05, protocol.NewRand(7))
	note := ""
	if size > 0 {
		note = fmt.Sprintf("size=%dB", size)
	}
	e.Put(p, name+".median_ms", stats.Median(xs), lo, hi, n, note)
	return time.Duration(stats.Median(xs) * 1e6)
}

// runMicro is E3.1: primitives, every proof (generation, verification,
// size) and the receipt chain of a k-seller certificate.
func (e *Env) runMicro(p Plan) error {
	cfg := p.Cfg
	n := p.Auctions
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	slow := maxi(1, n/20) // iterations of the expensive operations
	var sk, sk2 *bgn.SecretKey
	e.bench(p, sink, "bgn.keygen", mini(slow, 5), 0, func() { sk, _ = bgn.KeyGen(cfg.Bits) })
	sk2, err = bgn.KeyGen(cfg.Bits)
	if err != nil {
		return err
	}
	pk, pk2 := sk.PK, sk2.PK
	pk.Precompute()
	pk2.Precompute()
	x := pk.RandZN()
	g := pk.ExpG(pk.RandZN())
	gt := pk.ExpGT(pk.RandZN())
	e.bench(p, sink, "g1.exp", n, 0, func() { pk.Exp(g, x) })
	e.bench(p, sink, "g1.exp_fixed_base", n, 0, func() { pk.ExpG(x) })
	e.bench(p, sink, "g1.exp_small", n, 0, func() { pk.Exp(g, big.NewInt(16064)) })
	e.bench(p, sink, "gt.exp", n, 0, func() { pk.Exp(gt, x) })
	e.bench(p, sink, "gt.exp_fixed_base", n, 0, func() { pk.ExpGT(x) })
	e.bench(p, sink, "pairing", n, 0, func() { pk.Pair(g, g) })
	e.bench(p, sink, "pairing_product2", n, 0, func() { pk.PairProd(g, g, g, g) })
	e.bench(p, sink, "bgn.enc", n, pk.G1Len(), func() { pk.EncRand(big.NewInt(500)) })
	W := []int64{3, 7, 1, 9, 4, 2}
	C := make([]*pbcElem, len(W))
	for j := range C {
		C[j], _ = pk.EncRand(big.NewInt(int64(j)))
	}
	e.bench(p, sink, "g1.multiexp_d6", n, 0, func() { zk.ScoreCipher(pk, W, C) })
	enc := pk.EncodeG1(g)
	e.bench(p, sink, "g1.decode_full", n, len(enc), func() { pk.DecodeG1(enc, bgn.MemberFull) })
	e.bench(p, sink, "g1.decode_curve", n, len(enc), func() { pk.DecodeG1(enc, bgn.MemberCurve) })
	bound := cfg.VBound()
	tab := pk.BSGS(bound)
	sink.Write(metrics.Row{Labels: e.Labels(p), Party: "micro", Role: "micro", Kind: "value", Name: "micro.bsgs.steps", Value: float64(tab.Steps()), HasValue: true})
	rng := protocol.NewRand(3)
	e.bench(p, sink, "bsgs.early_exit", n, 0, func() {
		tab.Solve(pk.ExpZ2(big.NewInt(rng.Int63n(bound+1))), false)
	})
	e.bench(p, sink, "bsgs.constant_time", n, 0, func() {
		tab.Solve(pk.ExpZ2(big.NewInt(rng.Int63n(bound+1))), true)
	})
	om := pedersen.RandScalar()
	e.bench(p, sink, "pedersen.commit", n, 32, func() { pedersen.CommitInt(12345, om) })

	// Key validity (registration).
	ctx := []byte("micro")
	var kp *zk.KeyProof
	e.bench(p, sink, "keyproof.gen", slow, zk.KeyProofSize(pk), func() { kp = zk.ProveKey(sk, ctx, nil) })
	e.bench(p, sink, "keyproof.verify", slow, zk.KeyProofSize(pk), func() { zk.VerifyKey(pk, ctx, kp, nil) })

	// Offer proof.
	pol, X, err := protocol.BuildPolicy(cfg, rng)
	if err != nil {
		return err
	}
	zp := &zk.OfferPolicy{W: pol.W, M: pol.M, Br: pol.Br}
	var Coff []*pbcElem
	var pf *zk.OfferProof
	osz := zk.OfferProofSize(pk, zp) + pol.D*pk.G1Len()
	e.bench(p, sink, fmt.Sprintf("offer.gen_d%d", pol.D), slow, osz, func() { Coff, _, pf = zk.ProveOffer(pk, zp, X[0], ctx, nil) })
	e.bench(p, sink, fmt.Sprintf("offer.verify_d%d", pol.D), slow, osz, func() { zk.VerifyOffer(pk, zp, Coff, ctx, pf, nil) })

	// Round: tokens, cross-key messages, pairing, extraction, π_in, χ.
	am, em := cfg.Amax, cfg.Emax
	cS := zk.ScoreCipher(pk, pol.W, Coff)
	cS2, _ := pk2.EncRand(big.NewInt(pol.Score(X[1])))
	var tk *zk.Token
	var ts, ts2 *zk.TokenSecret
	var tp *zk.TokenProof
	_, ts2 = zk.MakeToken(pk2, cS2, 1+rng.Int63n(am), rng.Int63n(em+1))
	tokSize := func() int {
		var w codec.Writer
		tk.Encode(&w, pk)
		tp.Encode(&w, pk)
		return len(w.B)
	}
	e.bench(p, sink, "token.gen", n, 0, func() {
		tk, ts = zk.MakeToken(pk, cS, 1+rng.Int63n(am), rng.Int63n(em+1))
		tp = zk.ProveToken(pk, cS, tk, ts, am, em, ctx, nil)
	})
	e.bench(p, sink, "token.verify", n, tokSize(), func() { zk.VerifyToken(pk, cS, tk, am, em, ctx, tp, nil) })
	var xk *zk.CrossKey
	var xs *zk.CrossKeySecret
	var xp *zk.CrossKeyProof
	e.bench(p, sink, "crosskey.gen", n, 0, func() {
		xk, xs = zk.MakeCrossKey(pk2, ts.Alpha, ts.Beta)
		xp = zk.ProveCrossKey(pk, pk2, tk, ts, xk, xs, am, em, ctx, nil)
	})
	var wx codec.Writer
	xk.Encode(&wx, pk2)
	xp.Encode(&wx, pk, pk2, am, em)
	e.bench(p, sink, "crosskey.verify", n, len(wx.B), func() { zk.VerifyCrossKey(pk, pk2, tk, xk, am, em, ctx, xp, nil) })
	xkIn, _ := zk.MakeCrossKey(pk, ts2.Alpha, ts2.Beta)
	var Y *pbcElem
	e.bench(p, sink, "round.pairing", n, pk.GTLen(), func() { Y = zk.RoundValue(pk, tk, xkIn) })
	var v int64
	e.bench(p, sink, "round.extract_early", n, 0, func() { v, _, _ = tab.Solve(pk.Exp(Y, sk.Q1), false) })
	e.bench(p, sink, "round.extract_constant", n, 0, func() { tab.Solve(pk.Exp(Y, sk.Q1), true) })
	com := pedersen.CommitInt(v, om)
	var ip *zk.InputProof
	e.bench(p, sink, "inproof.gen", n, zk.InputProofSize(pk, bound), func() { ip = zk.ProveInput(sk, Y, com, v, om, bound, ctx) })
	e.bench(p, sink, "inproof.verify", n, zk.InputProofSize(pk, bound), func() { zk.VerifyInput(pk, Y, com, bound, ctx, ip) })
	w := cfg.Width()
	om2 := pedersen.RandScalar()
	com2 := pedersen.CommitInt(v/2, om2)
	P := zk.ChiStatement(com, com2, 0)
	rho := pedersen.RandScalar().Subtract(om, om2)
	var chi *zk.ChiProof
	e.bench(p, sink, fmt.Sprintf("chi.gen_w%d", w), n, zk.ChiSize(w), func() { chi = zk.ProveChi(P, big.NewInt(v-v/2), rho, w, ctx, nil) })
	e.bench(p, sink, fmt.Sprintf("chi.verify_w%d", w), n, zk.ChiSize(w), func() { zk.VerifyChi(P, w, ctx, chi, nil) })

	// Receipts and the certificate chain of k sellers.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var rc *protocol.Receipt
	e.bench(p, sink, "receipt.gen", n, 0, func() {
		rc = &protocol.Receipt{Ctx: protocol.RoundCtx{T: 1, I: 0, J: 1}, Gamma: 1, W: w, Chi: chi}
		copy(rc.ComI[:], com.Encode(nil))
		copy(rc.ComJ[:], com2.Encode(nil))
		rc.Link = protocol.LinkHash(&rc.Ctx, rc.StHash, rc.Gamma)
		rc.Chi = zk.ProveChi(P, big.NewInt(v-v/2), rho, w, protocol.ChiCtx(&rc.Ctx, rc.StHash), nil)
		rc.Sign(priv)
	})
	e.bench(p, sink, "receipt.verify", n, len(rc.Encode()), func() { protocol.VerifyReceipt(rc, pub, w, false, nil) })
	k := cfg.K
	e.bench(p, sink, fmt.Sprintf("cert.chain_verify_k%d", k), slow, (k-1)*len(rc.Encode()), func() {
		for i := 0; i < k-1; i++ {
			protocol.VerifyReceipt(rc, pub, w, false, nil)
		}
	})
	return nil
}

func mini(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// runKeys is E7.2: key generation and key-validity proofs at one size.
func (e *Env) runKeys(p Plan) error {
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	n := p.Auctions
	bits := p.Cfg.Bits
	var sk *bgn.SecretKey
	e.bench(p, sink, fmt.Sprintf("bgn.keygen_%d", bits), n, 0, func() { sk, _ = bgn.KeyGen(bits) })
	ctx := []byte("keys")
	var kp *zk.KeyProof
	size := zk.KeyProofSize(sk.PK) + len(sk.PK.Marshal())
	e.bench(p, sink, fmt.Sprintf("keyproof.gen_%d", bits), n, size, func() { kp = zk.ProveKey(sk, ctx, nil) })
	e.bench(p, sink, fmt.Sprintf("keyproof.verify_%d", bits), n, size, func() { zk.VerifyKey(sk.PK, ctx, kp, nil) })
	m := sk.PK.Marshal()
	e.Put(p, fmt.Sprintf("pk_bytes_%d", bits), float64(len(m)), 0, 0, 1, "serialised public key")
	e.bench(p, sink, fmt.Sprintf("bgn.precompute_bsgs_%d", bits), mini(n, 3), 0, func() {
		pk2, err := bgn.UnmarshalPublicKey(m) // fresh key: no cached tables
		if err != nil {
			panic(err)
		}
		pk2.Precompute()
		pk2.BSGS(p.Cfg.VBound())
	})
	return nil
}

// runAmortise is E7.3: per-auction cost when one setup serves N auctions.
func (e *Env) runAmortise(p Plan) error {
	cfg := p.Cfg
	c, err := e.auctions(p, cfg, nil)
	if err != nil {
		return err
	}
	var tot []float64
	for _, r := range c.Res {
		if r.Completed {
			tot = append(tot, r.Total.Seconds())
		}
	}
	setup := c.St[0].Elapsed.Seconds()
	n := maxi(1, p.PerSetup)
	e.Put(p, "setup_s", setup, 0, 0, 1, "critical path of one setup")
	e.Put(p, "auction_median_s", stats.Median(tot), 0, 0, len(tot), "")
	e.Put(p, fmt.Sprintf("per_auction_amortised_s@N=%d", n), setup/float64(n)+stats.Median(tot), 0, 0, len(tot), "setup/N + median auction")
	return nil
}
