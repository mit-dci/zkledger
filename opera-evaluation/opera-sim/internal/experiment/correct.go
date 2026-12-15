package experiment

import (
	"fmt"

	"opera-sim/internal/metrics"
	"opera-sim/internal/protocol"
)

// runMetamorphic checks one relation of E1.3 on p.Auctions random
// instances (each instance runs a base and a transformed auction):
//
//	M1  the winner does not depend on σ when scores are distinct
//	M2  a positive rescaling of all weights keeps the winner
//	M3  adding a seller dominated in every attribute keeps the winner
//	M4  equal top scores are resolved by the tie rule (lowest index)
//	M5  increasing a positively weighted attribute of the winner keeps it
func (e *Env) runMetamorphic(p Plan) error {
	cfg := *p.Cfg
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	st, err := e.NewSetup(p, &cfg, cfg.K+1, 0, sink)
	if err != nil {
		return err
	}
	lab := e.Labels(p)
	pass, n, invalid := 0, 0, 0
	for inst := 0; inst < p.Auctions; inst++ {
		rng := protocol.NewRand(protocol.AuctionSeed(&cfg, 0, inst))
		pol, X, err := protocol.BuildPolicy(&cfg, rng)
		if err != nil {
			return err
		}
		run := func(c *protocol.Config, pol *protocol.Policy, X [][]int64, a int) (*protocol.Result, error) {
			return protocol.RunAuction(c, st, 0, a, protocol.RunOptions{Sink: sink, Labels: lab, Policy: pol, X: X})
		}
		base, err := run(&cfg, pol, X, 2*inst)
		if err != nil {
			return err
		}
		if !base.Completed {
			invalid++
			continue
		}
		ok := false
		switch p.Relation {
		case "M1":
			if !distinct(base.Scores) {
				continue // relation only defined for distinct scores
			}
			r2, err := run(&cfg, pol, X, 2*inst+1) // other sid -> other σ
			if err != nil {
				return err
			}
			ok = r2.Completed && r2.Winner == base.Winner
		case "M2":
			c2 := cfg
			f := int64(2 + rng.Intn(2))
			c2.Br = cfg.Br * f
			pol2 := *pol
			pol2.W = scaleW(pol.W, f)
			pol2.Br = c2.Br
			r2, err := run(&c2, &pol2, X, 2*inst+1)
			if err != nil {
				return err
			}
			ok = r2.Completed && r2.Winner == base.Winner
		case "M3":
			c2 := cfg
			c2.K = cfg.K + 1
			pol2 := *pol
			pol2.K = c2.K
			w := X[base.Winner]
			dom := make([]int64, len(w))
			for j := range w {
				if w[j] > 0 {
					dom[j] = w[j] - 1 - rng.Int63n(w[j])
				}
			}
			X2 := append(append([][]int64(nil), X...), dom)
			r2, err := run(&c2, &pol2, X2, 2*inst+1)
			if err != nil {
				return err
			}
			ok = r2.Completed && r2.Winner == base.Winner
		case "M4":
			if cfg.K < 2 {
				continue
			}
			j := rng.Intn(cfg.K - 1)
			if j >= base.Winner {
				j++
			}
			X2 := append([][]int64(nil), X...)
			X2[j] = append([]int64(nil), X[base.Winner]...)
			want := base.Winner
			if j < want {
				want = j
			}
			r2, err := run(&cfg, pol, X2, 2*inst+1)
			if err != nil {
				return err
			}
			ok = r2.Completed && r2.Winner == want
		case "M5":
			w := append([]int64(nil), X[base.Winner]...)
			var cand []int
			for j := range w {
				if pol.W[j] > 0 && w[j] < pol.M[j] {
					cand = append(cand, j)
				}
			}
			if len(cand) == 0 {
				continue
			}
			j := cand[rng.Intn(len(cand))]
			w[j] += 1 + rng.Int63n(pol.M[j]-w[j])
			X2 := append([][]int64(nil), X...)
			X2[base.Winner] = w
			r2, err := run(&cfg, pol, X2, 2*inst+1)
			if err != nil {
				return err
			}
			ok = r2.Completed && r2.Winner == base.Winner
		}
		n++
		if ok {
			pass++
		} else {
			fmt.Printf("    %s violated on instance %d\n", p.Relation, inst)
		}
	}
	e.putRate(p, "relation_holds."+p.Relation, pass, n, "")
	if invalid > 0 {
		e.Put(p, "incomplete_base_runs", float64(invalid), 0, 0, p.Auctions, "")
	}
	return nil
}

func distinct(s []int64) bool {
	seen := map[int64]bool{}
	for _, v := range s {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func scaleW(w []int64, f int64) []int64 {
	out := make([]int64, len(w))
	for i, v := range w {
		out[i] = v * f
	}
	return out
}

// runEdge runs the boundary cases of E1.4: k ∈ {0,1,2}, S = 0, S = B_r,
// x = M, all-equal offers, w = w_min (accepted) and w = w_min − 1 (refused
// at setup).
func (e *Env) runEdge(p Plan) error {
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	base := *p.Cfg
	st, err := e.NewSetup(p, &base, maxi(base.K, 2), 0, sink)
	if err != nil {
		return err
	}
	lab := e.Labels(p)
	reps := maxi(1, p.Auctions/9)
	type tcase struct {
		name string
		mod  func(c *protocol.Config) // configuration change
		in   func(c *protocol.Config, pol *protocol.Policy, X [][]int64) (*protocol.Policy, [][]int64)
	}
	cases := []tcase{
		{"k=0", func(c *protocol.Config) { c.K = 0 }, nil},
		{"k=1", func(c *protocol.Config) { c.K = 1 }, nil},
		{"k=2", func(c *protocol.Config) { c.K = 2 }, nil},
		{"S=0", nil, func(c *protocol.Config, pol *protocol.Policy, X [][]int64) (*protocol.Policy, [][]int64) {
			for i := range X {
				X[i] = make([]int64, pol.D)
			}
			return pol, X
		}},
		{"S=B_r", nil, func(c *protocol.Config, pol *protocol.Policy, X [][]int64) (*protocol.Policy, [][]int64) {
			// unit weights with M = B_r/d exactly, one seller at the bound
			d := 5
			p2 := *pol
			p2.D = d
			p2.W, p2.M, p2.Dir = make([]int64, d), make([]int64, d), make([]int8, d)
			for j := 0; j < d; j++ {
				p2.W[j], p2.M[j], p2.Dir[j] = 1, c.Br/int64(d), 1
			}
			for i := range X {
				X[i] = make([]int64, d)
				for j := range X[i] {
					X[i][j] = (int64(i) * 7) % (p2.M[j] + 1)
				}
			}
			copy(X[len(X)-1], p2.M) // S = B_r, highest index
			return &p2, X
		}},
		{"x=M", nil, func(c *protocol.Config, pol *protocol.Policy, X [][]int64) (*protocol.Policy, [][]int64) {
			for i := range X {
				X[i] = append([]int64(nil), pol.M...)
			}
			return pol, X
		}},
		{"all-equal", nil, func(c *protocol.Config, pol *protocol.Policy, X [][]int64) (*protocol.Policy, [][]int64) {
			for i := range X {
				X[i] = append([]int64(nil), X[0]...)
			}
			return pol, X
		}},
		{"w=w_min", func(c *protocol.Config) { c.Version.W = c.WMin() }, nil},
	}
	for _, tc := range cases {
		pass := 0
		for rep := 0; rep < reps; rep++ {
			c := base
			if tc.mod != nil {
				tc.mod(&c)
			}
			if err := c.Validate(); err != nil {
				fmt.Printf("    %s: refused: %v\n", tc.name, err)
				continue
			}
			rng := protocol.NewRand(protocol.AuctionSeed(&c, 1, rep))
			pol, X, err := protocol.BuildPolicy(&c, rng)
			if err != nil {
				return err
			}
			if tc.in != nil {
				pol, X = tc.in(&c, pol, X)
			}
			res, err := protocol.RunAuction(&c, st, 0, rep, protocol.RunOptions{Sink: sink, Labels: lab, Policy: pol, X: X})
			if err != nil {
				return err
			}
			if res.Correct() {
				pass++
			} else {
				fmt.Printf("    %s: completed=%v winner=%d expected=%d %s\n", tc.name, res.Completed, res.Winner, res.Expected, abortNote(res))
			}
		}
		e.putRate(p, "edge."+tc.name, pass, reps, "")
	}
	// w = w_min - 1 must be refused at setup.
	c := base
	c.Version.W = c.WMin() - 1
	refused := 0
	if err := c.Validate(); err != nil {
		refused = 1
	}
	e.putRate(p, "edge.w=w_min-1_refused", refused, 1, fmt.Sprintf("w_min=%d", base.WMin()))
	sink.Write(metrics.Row{Labels: lab, Party: "auction", Role: "summary", Kind: "value", Name: "edge.w_min", Value: float64(base.WMin()), HasValue: true})
	return nil
}
