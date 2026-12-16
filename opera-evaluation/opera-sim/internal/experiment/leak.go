package experiment

import (
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"sort"
	"sync"
	"time"

	"opera-sim/internal/bgn"
	"opera-sim/internal/metrics"
	"opera-sim/internal/protocol"
	"opera-sim/internal/simnet"
	"opera-sim/internal/stats"
	"opera-sim/internal/zk"
)

// ------------------------------------------------------------ E9.2 lengths

// runLengths is E9.2: the length of every message, per type, over many
// honest auctions. A length that varies with the inputs is a side channel;
// the encodings are fixed-length, so every type should show one size.
func (e *Env) runLengths(p Plan) error {
	cfg := p.Cfg
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	type obs struct {
		size  float64
		score float64
	}
	var mu sync.Mutex
	byType := map[string][]obs{}
	var totals []float64
	for r := 0; r < p.Restarts; r++ {
		st, err := e.NewSetup(p, cfg, cfg.K, r, sink)
		if err != nil {
			return err
		}
		for a := 0; a < p.Auctions; a++ {
			var trace []*simnet.Envelope
			res, err := protocol.RunAuction(cfg, st, r, a, protocol.RunOptions{Sink: sink, Labels: e.Labels(p),
				Trace: func(m *simnet.Envelope) {
					mu.Lock()
					trace = append(trace, m)
					mu.Unlock()
				}})
			if err != nil {
				return err
			}
			if !res.Completed {
				continue
			}
			tot := 0.0
			for _, m := range trace {
				o := obs{size: float64(len(m.Data)), score: math.NaN()}
				if i := protocol.SellerIndex(m.From); i >= 0 && i < len(res.Scores) {
					o.score = float64(res.Scores[i])
				}
				name := protocol.TypeName(m.Type) + "/" + role(m.From)
				byType[name] = append(byType[name], o)
				tot += o.size
			}
			totals = append(totals, tot)
		}
	}
	names := make([]string, 0, len(byType))
	for n := range byType {
		names = append(names, n)
	}
	sort.Strings(names)
	varying := 0
	for _, n := range names {
		os := byType[n]
		var sz, sc, scSz []float64
		distinct := map[float64]bool{}
		for _, o := range os {
			sz = append(sz, o.size)
			distinct[o.size] = true
			if !math.IsNaN(o.score) {
				sc = append(sc, o.score)
				scSz = append(scSz, o.size)
			}
		}
		note := fmt.Sprintf("distinct sizes=%d", len(distinct))
		if len(distinct) > 1 {
			varying++
			if len(sc) > 2 {
				note += fmt.Sprintf(", corr(size, sender score)=%.3f", stats.Pearson(scSz, sc))
			}
		}
		e.Put(p, "size."+n+".mean_B", stats.Mean(sz), stats.Quantile(sz, 0), stats.Quantile(sz, 1), len(sz), note)
		e.Put(p, "size."+n+".std_B", stats.Std(sz), 0, 0, len(sz), "")
	}
	e.Put(p, "message_types_with_varying_size", float64(varying), 0, 0, len(names), "0 = no length channel")
	e.Put(p, "transcript_bytes.mean", stats.Mean(totals), stats.Quantile(totals, 0), stats.Quantile(totals, 1), len(totals), "per auction, all parties")
	e.Put(p, "transcript_bytes.std", stats.Std(totals), 0, 0, len(totals), "")
	return nil
}

func role(id simnet.PartyID) string {
	if protocol.SellerIndex(id) >= 0 {
		return "seller"
	}
	return protocol.PartyName(id)
}

// ------------------------------------------------------------- E9.3 timing

// timingModes are the two extraction implementations compared by E9.3/E9.4.
var timingModes = []struct {
	name   string
	const_ bool
}{{"early_exit", false}, {"constant_time", true}}

// miCap bounds the sample used by the O(n²) MI estimator and its
// permutation test.
const miCap = 2000

// putMI writes the KSG estimate of I(x; y) in bits with a permutation
// p-value, on a random subsample of at most miCap points.
func (e *Env) putMI(p Plan, name string, x, y []float64, rng *rand.Rand) {
	if len(x) < 20 {
		return
	}
	if len(x) > miCap {
		idx := rng.Perm(len(x))[:miCap]
		xs, ys := make([]float64, miCap), make([]float64, miCap)
		for i, j := range idx {
			xs[i], ys[i] = x[j], y[j]
		}
		x, y = xs, ys
	}
	stat := func(a, b []float64) float64 { return stats.KSG(a, b, 3, rng) }
	obs, pv := stats.PermutationP(x, y, stat, 100, rng)
	e.Put(p, name+".mi_bits", obs, 0, 0, len(x), fmt.Sprintf("KSG k=3; permutation p=%.3g (100 perms)", pv))
	e.Put(p, name+".pearson", stats.Pearson(x, y), 0, 0, len(x), "")
}

// runTiming is E9.3 end to end: each seller's extraction time and the
// time from round start to its commitment (what the network sees),
// against its score S and its comparator input v, for early-exit and
// constant-time BSGS.
func (e *Env) runTiming(p Plan) error {
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	rng := protocol.NewRand(p.Cfg.Seed + 9)
	med := map[string]float64{}
	for _, m := range timingModes {
		cfg := *p.Cfg
		cfg.ConstTimeBSGS = m.const_
		cfg.LogSecrets = true
		var S, V, ext, off []float64
		for r := 0; r < p.Restarts; r++ {
			st, err := e.NewSetup(p, &cfg, cfg.K, r, sink)
			if err != nil {
				return err
			}
			for a := 0; a < p.Auctions; a++ {
				lab := e.Labels(p)
				lab.ConfigID += "/" + m.name
				res, err := protocol.RunAuction(&cfg, st, r, a, protocol.RunOptions{Sink: sink, Labels: lab})
				if err != nil {
					return err
				}
				for _, s := range res.Samples {
					if s.Extract <= 0 {
						continue
					}
					S = append(S, float64(s.S))
					V = append(V, float64(s.V))
					ext = append(ext, s.Extract.Seconds()*1e3)
					off = append(off, s.CommitOffset.Seconds()*1e3)
				}
			}
		}
		e.putMI(p, m.name+".extract_vs_S", ext, S, rng)
		e.putMI(p, m.name+".extract_vs_v", ext, V, rng)
		e.putMI(p, m.name+".commit_offset_vs_S", off, S, rng)
		med[m.name] = stats.Median(ext)
		e.Put(p, m.name+".extract.median_ms", stats.Median(ext), stats.Quantile(ext, 0.05), stats.Quantile(ext, 0.95), len(ext), "[p5, p95]")
	}
	if med["early_exit"] > 0 {
		e.Put(p, "constant_time.cost_ratio", med["constant_time"]/med["early_exit"], 0, 0, 0, "median extraction, constant / early exit")
	}
	return nil
}

// runTimingMicro is E9.3 in isolation: the round step of one seller
// (tokens, cross-key message, pairing product, extraction) on random
// scores, without network or proofs, so that the timing is not diluted.
func (e *Env) runTimingMicro(p Plan) error {
	cfg := p.Cfg
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	skA, err := bgn.KeyGen(cfg.Bits)
	if err != nil {
		return err
	}
	skB, err := bgn.KeyGen(cfg.Bits)
	if err != nil {
		return err
	}
	pkA, pkB := skA.PK, skB.PK
	pkA.Precompute()
	pkB.Precompute()
	bound := cfg.VBound()
	tab := pkA.BSGS(bound)
	rng := protocol.NewRand(cfg.Seed + 11)
	am, em := cfg.Amax, cfg.Emax
	lab := e.Labels(p)
	med := map[string]float64{}
	for _, m := range timingModes {
		var S, V, ext, step []float64
		for i := 0; i < p.Auctions; i++ {
			s := rng.Int63n(cfg.Br + 1)
			cS, _ := pkA.EncRand(big.NewInt(s))
			cO, _ := pkB.EncRand(big.NewInt(rng.Int63n(cfg.Br + 1)))
			var v int64
			var dExt time.Duration
			dStep := simnet.Measure(func() {
				tk, _ := zk.MakeToken(pkA, cS, 1+rng.Int63n(am), rng.Int63n(em+1))
				_, tsO := zk.MakeToken(pkB, cO, 1+rng.Int63n(am), rng.Int63n(em+1))
				xk, _ := zk.MakeCrossKey(pkA, tsO.Alpha, tsO.Beta)
				Y := zk.RoundValue(pkA, tk, xk)
				Z := pkA.Exp(Y, skA.Q1)
				dExt = simnet.Measure(func() { v, _, _ = tab.Solve(Z, m.const_) })
			})
			S = append(S, float64(s))
			V = append(V, float64(v))
			ext = append(ext, dExt.Seconds()*1e3)
			step = append(step, dStep.Seconds()*1e3)
			sink.Write(metrics.Row{Labels: lab, Party: "micro", Role: "micro", Kind: "micro", Name: "micro.round_extract." + m.name,
				Round: i, Wall: int64(dExt), CPUUser: int64(dExt), Value: float64(v), HasValue: true})
		}
		e.putMI(p, m.name+".extract_vs_v", ext, V, rng)
		e.putMI(p, m.name+".extract_vs_S", ext, S, rng)
		e.putMI(p, m.name+".round_step_vs_S", step, S, rng)
		med[m.name] = stats.Median(ext)
		e.Put(p, m.name+".extract.median_ms", stats.Median(ext), stats.Quantile(ext, 0.05), stats.Quantile(ext, 0.95), len(ext), "[p5, p95]")
		e.Put(p, m.name+".round_step.median_ms", stats.Median(step), stats.Quantile(step, 0.05), stats.Quantile(step, 0.95), len(step), "[p5, p95]")
	}
	if med["early_exit"] > 0 {
		e.Put(p, "constant_time.cost_ratio", med["constant_time"]/med["early_exit"], 0, 0, 0, "median extraction, constant / early exit")
	}
	return nil
}

// ------------------------------------------------------- E9.4 distinguisher

// classInputs draws seller inputs from class c: attributes uniform in the
// lower (c = 0) or upper (c = 1) half of their range, then assigns them so
// that seller i has rank i (seller 0 best). Both classes therefore yield
// the same winner and, for the same order σ, the same round outcomes: the
// ideal functionality leaks the same thing.
func classInputs(pol *protocol.Policy, k, c int, rng *rand.Rand) [][]int64 {
	X := make([][]int64, k)
	for i := range X {
		x := make([]int64, pol.D)
		for j := range x {
			half := pol.M[j] / 2
			x[j] = int64(c)*half + rng.Int63n(half+1)
		}
		X[i] = x
	}
	sort.SliceStable(X, func(a, b int) bool { return pol.Score(X[a]) > pol.Score(X[b]) })
	return X
}

// transcriptFeatures turns one auction into a fixed-length vector for the
// distinguisher: per-type byte counts, the round-outcome pattern, the
// winner's position in σ, and (timing set) the per-round commit offsets.
func transcriptFeatures(res *protocol.Result, sizes map[uint8]int, k int, timing bool) []float64 {
	var f []float64
	for t := uint8(0); t < 32; t++ {
		f = append(f, float64(sizes[t]))
	}
	for t := 0; t < k-1; t++ {
		g := 0.0
		if t < len(res.Gammas) && res.Gammas[t] {
			g = 1
		}
		f = append(f, g)
	}
	pos := -1.0
	for i, s := range res.Sigma {
		if s == res.Winner {
			pos = float64(i)
		}
	}
	f = append(f, pos)
	if timing {
		off := make([]float64, 2*(k-1))
		for _, s := range res.Samples {
			t := s.Round - 1
			if t < 0 || t >= k-1 || t >= len(res.Matches) {
				continue
			}
			side := 0
			if res.Matches[t].J == s.Seller {
				side = 1
			}
			off[2*t+side] = s.CommitOffset.Seconds() * 1e3
		}
		f = append(f, off...)
	}
	return f
}

// runDistinguisher is E9.4: can a classifier tell two input distributions
// apart that the ideal functionality cannot? Reported: cross-validated AUC
// (0.5 = no advantage) on public features and on public plus timing
// features, for early-exit and constant-time extraction.
func (e *Env) runDistinguisher(p Plan) error {
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	k := p.Cfg.K
	for _, m := range timingModes {
		cfg := *p.Cfg
		cfg.ConstTimeBSGS = m.const_
		cfg.LogSecrets = true
		var pub, tim [][]float64
		var y []int
		for r := 0; r < p.Restarts; r++ {
			st, err := e.NewSetup(p, &cfg, k, r, sink)
			if err != nil {
				return err
			}
			rng := protocol.NewRand(protocol.AuctionSeed(&cfg, r, -1))
			pol, _, err := protocol.BuildPolicy(&cfg, rng)
			if err != nil {
				return err
			}
			for a := 0; a < p.Auctions; a++ {
				c := a % 2
				X := classInputs(pol, k, c, rng)
				var mu sync.Mutex
				sizes := map[uint8]int{}
				lab := e.Labels(p)
				lab.ConfigID += "/" + m.name // class = auction index mod 2
				res, err := protocol.RunAuction(&cfg, st, r, a, protocol.RunOptions{Sink: sink, Labels: lab, Policy: pol, X: X,
					Trace: func(msg *simnet.Envelope) {
						mu.Lock()
						sizes[msg.Type] += len(msg.Data)
						mu.Unlock()
					}})
				if err != nil {
					return err
				}
				if !res.Completed {
					continue
				}
				pub = append(pub, transcriptFeatures(res, sizes, k, false))
				tim = append(tim, transcriptFeatures(res, sizes, k, true))
				y = append(y, c)
			}
		}
		rng := protocol.NewRand(p.Cfg.Seed + 13)
		auc, lo, hi := stats.CrossValAUC(pub, y, 5, 100, 0.1, rng)
		pv := stats.PermutationAUCp(pub, y, auc, 5, 100, 0.1, 200, rng)
		e.Put(p, m.name+".auc_public", auc, lo, hi, len(y), fmt.Sprintf("sizes, round outcomes, winner position; stratified 5-fold CV, boosted stumps; permutation p=%.3f", pv))
		auc, lo, hi = stats.CrossValAUC(tim, y, 5, 100, 0.1, rng)
		pv = stats.PermutationAUCp(tim, y, auc, 5, 100, 0.1, 200, rng)
		e.Put(p, m.name+".auc_public_timing", auc, lo, hi, len(y), fmt.Sprintf("plus per-round commit offsets; permutation p=%.3f", pv))
	}
	return nil
}
