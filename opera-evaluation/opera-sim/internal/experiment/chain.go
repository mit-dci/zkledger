package experiment

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"opera-sim/internal/chainsim"
	"opera-sim/internal/metrics"
	"opera-sim/internal/protocol"
	"opera-sim/internal/simnet"
	"opera-sim/internal/stats"
)

var reChain = regexp.MustCompile(`topology=(\S+) L=([0-9]+)`)

// Chain sweeps (E10.1): the load sweep runs at R = 1, the rerun-budget
// sweep at the table load.
var (
	ChainLoads = []float64{0.25, 0.5, 0.7, 1.0, 1.25, 1.5, 2.0}
	ChainRs    = []int{0, 1, 2, 3}
	TableLoad  = 0.7
)

// costJSON is the cost-model file: either the collapsed form
// (alpha, beta, gamma, E) or the phase coefficients of Eq. (eval-model)
// as fitted by `aggregate.py model`, with d and w.
type costJSON struct {
	Alpha, Beta, Gamma, E *float64
	A0, A1, A2, B0, B1    *float64
	V0, V1, C0, C1        *float64
	D, W                  int
	TTP0, TTP1            *float64
	Source                string
	R2                    float64
}

func f(p *float64, def float64) float64 {
	if p == nil {
		return def
	}
	return *p
}

// Nominal trusted-comparator cost: plaintext comparisons at a trusted
// party over TLS (no measurement; the TTP baseline is not implemented).
const ttp0, ttp1 = 0.005, 0.0005

func loadCost(path string) (chainsim.CostModel, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return chainsim.CostModel{}, err
	}
	var c costJSON
	if err := json.Unmarshal(b, &c); err != nil {
		return chainsim.CostModel{}, fmt.Errorf("%s: %v", path, err)
	}
	m := chainsim.CostModel{TTP0: f(c.TTP0, ttp0), TTP1: f(c.TTP1, ttp1), Source: c.Source, R2: c.R2,
		Gamma: f(c.Gamma, 4), E: f(c.E, 3.5)}
	if m.Source == "" {
		m.Source = path
	}
	if c.Alpha != nil || c.Beta != nil {
		m.Alpha, m.Beta = f(c.Alpha, 0), f(c.Beta, 0)
		return m, nil
	}
	// Phase form: T = a0 + k(a1 + a2 d) + (k−1)(b0 + b1 w) + v0 + v1(k−1) + c0 + c1 k.
	d, w := float64(c.D), float64(c.W)
	rnd := f(c.B0, 0) + f(c.B1, 0)*w
	m.Alpha = f(c.A0, 0) - rnd + f(c.V0, 0) - f(c.V1, 0) + f(c.C0, 0)
	m.Beta = f(c.A1, 0) + f(c.A2, 0)*d + rnd + f(c.V1, 0) + f(c.C1, 0)
	return m, nil
}

// costModel returns the decision-time model of the plan's version: the
// --cost-model file, a cached calibration, or a new calibration.
func (e *Env) costModel(p Plan) (chainsim.CostModel, error) {
	if e.O.CostModel != "" {
		return loadCost(e.O.CostModel)
	}
	cfg := p.Cfg
	name := fmt.Sprintf("cost_model_%s_%d_d%d.json", cfg.Version.Name, cfg.Bits, cfg.D)
	path := filepath.Join(e.O.OutDir, name)
	if m, err := loadCost(path); err == nil {
		return m, nil
	}
	m, err := e.calibrate(p)
	if err != nil {
		return m, err
	}
	b, _ := json.MarshalIndent(map[string]interface{}{"alpha": m.Alpha, "beta": m.Beta, "gamma": m.Gamma, "E": m.E,
		"ttp0": m.TTP0, "ttp1": m.TTP1, "source": m.Source, "r2": m.R2}, "", "  ")
	os.WriteFile(path, b, 0o644)
	return m, nil
}

// calibrate fits T(k, rtt) = α + β·k + rtt·(γ + E·(k−1)) to simulated
// auctions of the plan's version at k ∈ {2, 4, 8} on a LAN and k ∈ {2, 8}
// at 50 ms RTT.
func (e *Env) calibrate(p Plan) (chainsim.CostModel, error) {
	reps := e.O.Calibrate
	if reps <= 0 {
		reps = 2
	}
	cfg := *p.Cfg
	cfg.Fault, cfg.FaultFrac, cfg.LogSecrets = "", 0, false
	cp := p
	cp.ID = p.ID + "-calibration"
	sink, err := e.Sink(cp.ID)
	if err != nil {
		return chainsim.CostModel{}, err
	}
	defer sink.Close()
	fmt.Printf("  calibrating the cost model of %s at %d bits (%d auctions per point)\n", cfg.Version.Name, cfg.Bits, reps)
	st, err := e.NewSetup(cp, &cfg, 8, 0, sink)
	if err != nil {
		return chainsim.CostModel{}, err
	}
	var X [][]float64
	var y []float64
	for _, pt := range []struct {
		k   int
		rtt float64 // ms
	}{{2, 0.3}, {4, 0.3}, {8, 0.3}, {2, 50}, {8, 50}} {
		c := cfg
		c.K = pt.k
		c.Net = simnet.NetModel{Default: simnet.LinkSpec{OneWay: time.Duration(pt.rtt / 2 * float64(time.Millisecond)), BWMbps: 10000}}
		if err := c.Validate(); err != nil {
			return chainsim.CostModel{}, err
		}
		for a := 0; a < reps; a++ {
			lab := e.Labels(cp)
			lab.ConfigID = fmt.Sprintf("%s/k=%d/rtt=%g", cp.ID, pt.k, pt.rtt)
			res, err := protocol.RunAuction(&c, st, 0, a, protocol.RunOptions{Sink: sink, Labels: lab})
			if err != nil {
				return chainsim.CostModel{}, err
			}
			if !res.Completed {
				return chainsim.CostModel{}, fmt.Errorf("calibration auction k=%d rtt=%gms did not complete: %s", pt.k, pt.rtt, abortNote(res))
			}
			r := pt.rtt / 1000
			X = append(X, []float64{1, float64(pt.k), r, r * float64(pt.k-1)})
			y = append(y, res.Total.Seconds())
		}
	}
	b, r2 := stats.OLS(X, y)
	if b == nil {
		return chainsim.CostModel{}, fmt.Errorf("calibration: singular fit")
	}
	m := chainsim.CostModel{Alpha: b[0], Beta: b[1], Gamma: b[2], E: b[3], TTP0: ttp0, TTP1: ttp1, R2: r2,
		Source: fmt.Sprintf("calibrated: %s, %d bits, d=%d, %d auctions", cfg.Version.Name, cfg.Bits, cfg.D, len(y))}
	e.Put(cp, "cost.alpha_s", m.Alpha, 0, 0, len(y), m.Source)
	e.Put(cp, "cost.beta_s_per_seller", m.Beta, 0, 0, len(y), "")
	e.Put(cp, "cost.gamma_rtts", m.Gamma, 0, 0, len(y), "round trips outside the tournament")
	e.Put(cp, "cost.E_rtts_per_round", m.E, 0, 0, len(y), "")
	e.Put(cp, "cost.r2", r2, 0, 0, len(y), "")
	return m, nil
}

func (e *Env) graph(topo string, seed int64) (*chainsim.Graph, string) {
	if strings.HasPrefix(topo, "waxman") {
		n, err := strconv.Atoi(strings.TrimPrefix(topo, "waxman"))
		if err != nil || n < 3 {
			return nil, "bad topology " + topo
		}
		return chainsim.Waxman(n, rand.New(rand.NewSource(seed))), ""
	}
	if e.O.TopologyDir == "" {
		return nil, topo + ": pass --topology-dir with " + topo + ".gml (Internet Topology Zoo)"
	}
	g, err := chainsim.LoadGML(filepath.Join(e.O.TopologyDir, topo+".gml"), topo)
	if err != nil {
		return nil, err.Error()
	}
	return g, ""
}

type chainKey struct {
	load  float64
	R     int
	strat string
}

// runChain is E10.1.
func (e *Env) runChain(p Plan) error {
	m := reChain.FindStringSubmatch(p.Row["notes"])
	if m == nil {
		e.Put(p, "skipped", 0, 0, 0, 0, "no topology=… L=… in the notes")
		return nil
	}
	topo := m[1]
	L, _ := strconv.Atoi(m[2])
	if _, why := e.graph(topo, 0); why != "" {
		fmt.Printf("  skipped: %s\n", why)
		e.Put(p, "skipped", 0, 0, 0, 0, why)
		return nil
	}
	cm, err := e.costModel(p)
	if err != nil {
		return err
	}
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	vals := map[chainKey][]chainsim.Summary{}
	pops := map[chainKey][][3]float64{} // PoP, per-function part, decision-time part
	for seed := 0; seed < p.Restarts; seed++ {
		g, _ := e.graph(topo, p.Cfg.Seed+int64(seed))
		run := func(load float64, R int, strats []string) {
			cfg := chainsim.Defaults()
			cfg.Graph, cfg.L, cfg.K, cfg.Requests = g, L, p.Cfg.K, p.Auctions
			cfg.Load, cfg.R, cfg.Br, cfg.Cost = load, R, p.Cfg.Br, cm
			cfg.Seed = p.Cfg.Seed + 1000003*int64(seed+1)
			res, err := chainsim.Scenario(&cfg, strats)
			if err != nil {
				panic(err)
			}
			opt := chainsim.Summarise(res["OPT"]).Utility
			greedy := chainsim.Summarise(res["GREEDY"]).Utility
			for _, s := range strats {
				sm := chainsim.Summarise(res[s])
				k := chainKey{load, R, s}
				vals[k] = append(vals[k], sm)
				pop := [3]float64{math.NaN(), math.NaN(), math.NaN()}
				if opt > 0 {
					pop[0] = 100 * (opt - sm.Utility) / opt
					if chainsim.OPERA(s) {
						pop[1] = 100 * (opt - greedy) / opt
						pop[2] = 100 * (greedy - sm.Utility) / opt
					}
				}
				pops[k] = append(pops[k], pop)
				lab := e.Labels(p)
				lab.Restart, lab.Auction = seed, -1
				note := fmt.Sprintf("load=%.2f R=%d L=%d topology=%s", load, R, L, topo)
				for name, v := range map[string]float64{"AR": sm.AR, "FR": sm.FR, "reruns": sm.Reruns, "T_dec_p50_s": sm.TDecP50,
					"T_dec_p95_s": sm.TDecP95, "SLA": sm.SLA, "bits": sm.Bits, "utility": sm.Utility, "cpu_util": sm.CPUUtil,
					"reservation_failures": sm.ResFail, "PoP_pct": pop[0]} {
					if !math.IsNaN(v) {
						sink.Write(metrics.Row{Labels: lab, Party: s, Role: "chain", Kind: "value", Name: "chain." + name, Value: v, HasValue: true, Note: note})
					}
				}
			}
		}
		for _, load := range ChainLoads {
			run(load, 1, chainsim.Strategies)
		}
		for _, R := range ChainRs {
			if R != 1 {
				run(TableLoad, R, []string{"M0", "M1", "M2", "OPT", "GREEDY"})
			}
		}
	}
	// Summary: mean over seeds with a bootstrap CI.
	rng := protocol.NewRand(p.Cfg.Seed + 17)
	keys := make([]chainKey, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].load != keys[b].load {
			return keys[a].load < keys[b].load
		}
		if keys[a].R != keys[b].R {
			return keys[a].R < keys[b].R
		}
		return order(keys[a].strat) < order(keys[b].strat)
	})
	put := func(k chainKey, metric string, x []float64) {
		var y []float64
		for _, v := range x {
			if !math.IsNaN(v) {
				y = append(y, v)
			}
		}
		if len(y) == 0 {
			return
		}
		lo, hi := stats.BootstrapCI(y, stats.Mean, 1000, 0.05, rng)
		e.putQuiet(p, fmt.Sprintf("load=%.2f/R=%d/%s/%s", k.load, k.R, k.strat, metric), stats.Mean(y), lo, hi, len(y), "mean over seeds")
	}
	fmt.Printf("  cost model: T(k) = %.3g + %.3g·k + rtt·(%.3g + %.3g·(k−1)) s  [%s]\n", cm.Alpha, cm.Beta, cm.Gamma, cm.E, cm.Source)
	fmt.Printf("  %-5s %-2s %-6s %7s %7s %7s %9s %9s %7s %7s %7s\n", "load", "R", "strat", "AR", "FR", "reruns", "Tdec50 s", "Tdec95 s", "bits", "PoP %", "SLA")
	for _, k := range keys {
		sm := vals[k]
		col := func(g func(chainsim.Summary) float64) []float64 {
			var x []float64
			for _, s := range sm {
				x = append(x, g(s))
			}
			return x
		}
		pc := func(i int) []float64 {
			var x []float64
			for _, v := range pops[k] {
				x = append(x, v[i])
			}
			return x
		}
		metricsOf := map[string][]float64{
			"AR": col(func(s chainsim.Summary) float64 { return s.AR }), "FR": col(func(s chainsim.Summary) float64 { return s.FR }),
			"reruns": col(func(s chainsim.Summary) float64 { return s.Reruns }), "T_dec_p50_s": col(func(s chainsim.Summary) float64 { return s.TDecP50 }),
			"T_dec_p95_s": col(func(s chainsim.Summary) float64 { return s.TDecP95 }), "SLA": col(func(s chainsim.Summary) float64 { return s.SLA }),
			"cpu_util": col(func(s chainsim.Summary) float64 { return s.CPUUtil }), "reservation_failures": col(func(s chainsim.Summary) float64 { return s.ResFail }),
			"PoP_pct": pc(0),
		}
		if chainsim.OPERA(k.strat) {
			metricsOf["bits"] = col(func(s chainsim.Summary) float64 { return s.Bits })
			metricsOf["PoP_per_function_pct"] = pc(1)
			metricsOf["PoP_decision_time_pct"] = pc(2)
			metricsOf["sla_overstater_detection"] = col(func(s chainsim.Summary) float64 { return s.OverDetect })
			metricsOf["sla_deployments_to_detect"] = col(func(s chainsim.Summary) float64 { return s.DeployToDetect })
			metricsOf["sla_false_flag"] = col(func(s chainsim.Summary) float64 { return s.FalseFlag })
		}
		names := make([]string, 0, len(metricsOf))
		for n := range metricsOf {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			put(k, n, metricsOf[n])
		}
		mn := func(n string) float64 {
			x := metricsOf[n]
			var y []float64
			for _, v := range x {
				if !math.IsNaN(v) {
					y = append(y, v)
				}
			}
			if len(y) == 0 {
				return math.NaN()
			}
			return stats.Mean(y)
		}
		if k.R == 1 || k.load == TableLoad {
			fmt.Printf("  %-5.2f %-2d %-6s %7.3f %7.3f %7.2f %9.3g %9.3g %7.1f %7.1f %7.3f\n", k.load, k.R, k.strat,
				mn("AR"), mn("FR"), mn("reruns"), mn("T_dec_p50_s"), mn("T_dec_p95_s"), mn("bits"), mn("PoP_pct"), mn("SLA"))
		}
	}
	return nil
}

func order(s string) int {
	for i, x := range chainsim.Strategies {
		if x == s {
			return i
		}
	}
	return len(chainsim.Strategies)
}
