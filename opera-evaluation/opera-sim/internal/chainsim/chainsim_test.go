package chainsim

import (
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestWaxmanConnected(t *testing.T) {
	for _, n := range []int{50, 100, 200} {
		g := Waxman(n, rand.New(rand.NewSource(int64(n))))
		if len(g.components()) != 1 {
			t.Fatalf("waxman%d not connected", n)
		}
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				if math.IsInf(g.Lat[i][j], 0) || math.Abs(g.Lat[i][j]-g.Lat[j][i]) > 1e-9 {
					t.Fatalf("latency %d-%d = %v", i, j, g.Lat[i][j])
				}
			}
		}
	}
}

func TestGML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "t.gml")
	os.WriteFile(p, []byte(`graph [
  node [ id 0 label "A" Longitude 0.0 Latitude 51.5 ]
  node [ id 1 label "B" Longitude 2.35 Latitude 48.85 graphics [ x 1 ] ]
  node [ id 2 label "C" ]
  node [ id 3 label "D" Longitude 13.4 Latitude 52.5 ]
  edge [ source 0 target 1 ]
  edge [ source 1 target 2 ]
  edge [ source 2 target 3 ]
]`), 0o644)
	g, err := LoadGML(p, "t")
	if err != nil {
		t.Fatal(err)
	}
	if g.N != 4 || len(g.components()) != 1 {
		t.Fatalf("n=%d", g.N)
	}
	// London–Paris ≈ 344 km → ≈ 1.72 ms + switching delay.
	if d := g.Lat[0][1]; d < 1.6 || d > 1.9 {
		t.Fatalf("London-Paris latency %.3f ms", d)
	}
}

func scenario(t *testing.T, L int, load float64) map[string]*Result {
	cfg := Defaults()
	cfg.Graph = Waxman(50, rand.New(rand.NewSource(1)))
	cfg.L, cfg.K, cfg.Requests, cfg.Load, cfg.Seed = L, 10, 400, load, 3
	cfg.Cost = CostModel{Alpha: 1, Beta: 0.5, Gamma: 4, E: 3.5, TTP0: 0.01, TTP1: 0.001}
	r, err := Scenario(&cfg, Strategies)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestStrategies(t *testing.T) {
	for _, L := range []int{2, 4, 6} {
		r := scenario(t, L, 0.3)
		sm := map[string]Summary{}
		for _, s := range Strategies {
			sm[s] = Summarise(r[s])
			t.Logf("L=%d %-6s AR=%.3f FR=%.3f reruns=%.2f Tdec50=%.2fs bits=%.1f U=%.1f SLA=%.3f util=%.3f",
				L, s, sm[s].AR, sm[s].FR, sm[s].Reruns, sm[s].TDecP50, sm[s].Bits, sm[s].Utility, sm[s].SLA, sm[s].CPUUtil)
		}
		// Every accepted chain meets the committed latency bound and
		// capacity is never overdrawn (checked by construction); OPT
		// accepts at least as often as RAND at low load, and M2 at least
		// as often as M0.
		if sm["M2"].AR+0.02 < sm["M0"].AR {
			t.Errorf("L=%d: M2 AR %.3f below M0 %.3f", L, sm["M2"].AR, sm["M0"].AR)
		}
		if sm["OPT"].AR+0.02 < sm["GREEDY"].AR {
			t.Errorf("L=%d: OPT AR %.3f below GREEDY %.3f", L, sm["OPT"].AR, sm["GREEDY"].AR)
		}
		for _, s := range Strategies {
			for _, o := range r[s].Out {
				if o.Accepted && len(o.alloc) != L {
					t.Fatalf("%s: allocation of length %d", s, len(o.alloc))
				}
			}
		}
	}
}

// TestOptDominates checks on a static world (no contention) that OPT's
// utility per request is at least GREEDY's whenever both accept.
func TestOptDominates(t *testing.T) {
	cfg := Defaults()
	cfg.Graph = Waxman(50, rand.New(rand.NewSource(2)))
	cfg.L, cfg.K, cfg.Requests, cfg.Load, cfg.Seed = 4, 10, 300, 0.01, 5
	rng := rand.New(rand.NewSource(cfg.Seed))
	w := NewWorld(&cfg, rng)
	reqs := Requests(&cfg, w, rng)
	for _, q := range reqs {
		s := &state{cfg: &cfg, w: w, free: append([]resources(nil), w.Cap...), rng: rand.New(rand.NewSource(1))}
		ex := func() []map[int]bool {
			e := make([]map[int]bool, cfg.L)
			for i := range e {
				e[i] = map[int]bool{}
			}
			return e
		}
		b := 3
		var out Outcome
		g := s.planSequential("GREEDY", q, ex(), &b, &out)
		o := s.planOpt(q, ex())
		if g != nil && o == nil {
			t.Fatalf("request %d: greedy found a chain, OPT did not", q.ID)
		}
		if g == nil || o == nil {
			continue
		}
		ug, uo := 0.0, 0.0
		for i := range g {
			ug += float64(g[i].Score)
			uo += float64(o[i].Score)
		}
		if uo < ug {
			t.Fatalf("request %d: OPT utility %.0f below greedy %.0f", q.ID, uo, ug)
		}
		if s.chainLatency(q, o, false) > q.Budget+1e-9 || s.chainLatency(q, g, false) > q.Budget+1e-9 {
			t.Fatalf("request %d: bound violated", q.ID)
		}
	}
}
