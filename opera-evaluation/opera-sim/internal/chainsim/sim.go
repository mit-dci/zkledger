package chainsim

import (
	"container/heap"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"time"
)

// Function is a catalogue entry: resource demands and the range of
// processing latencies a domain can offer for it.
type Function struct {
	Name           string
	CPU, Mem, BW   float64 // vCPU, GB, Mbps
	ProcLo, ProcHi float64 // ms
}

// Catalogue is the set of eight network functions chains are drawn from.
var Catalogue = []Function{
	{"firewall", 2, 4, 1000, 0.2, 1.0},
	{"nat", 1, 2, 1000, 0.1, 0.5},
	{"ids", 4, 8, 500, 1.0, 4.0},
	{"dpi", 8, 16, 500, 2.0, 6.0},
	{"lb", 2, 4, 2000, 0.2, 0.8},
	{"cache", 4, 32, 1000, 0.5, 2.0},
	{"wanopt", 4, 8, 500, 1.0, 3.0},
	{"transcoder", 16, 16, 200, 5.0, 15.0},
}

// Strategies in the order they are reported.
var Strategies = []string{"M0", "M1", "M2", "OPT", "GREEDY", "TTP", "RAND"}

// OPERA reports whether a strategy runs OPERA auctions.
func OPERA(s string) bool { return s == "M0" || s == "M1" || s == "M2" }

// CostModel gives the decision time of one auction with k sellers:
// T(k, rtt) = Alpha + Beta·k + rtt·(Gamma + E·(k−1)) seconds, the compute
// part of Eq. (eval-model) collapsed to its linear form in k plus the
// network term (E round trips per tournament round).
type CostModel struct {
	Alpha, Beta, Gamma, E float64
	TTP0, TTP1            float64 // trusted comparator: TTP0 + TTP1·k (+ 2 rtt)
	Source                string
	R2                    float64
}

// Auction is the decision time of one OPERA auction.
func (c CostModel) Auction(k int, rtt float64) float64 {
	if k <= 0 {
		return 0
	}
	t := c.Alpha + c.Beta*float64(k) + rtt*(c.Gamma+c.E*float64(k-1))
	return math.Max(t, 0)
}

// TTPTime is the decision time of the trusted-comparator baseline.
func (c CostModel) TTPTime(k int, rtt float64) float64 {
	return c.TTP0 + c.TTP1*float64(k) + 2*rtt
}

// Config is one chain-level scenario.
type Config struct {
	Graph     *Graph
	L         int     // chain length
	K         int     // domains hosting each function
	Requests  int     // arrivals per run
	Load      float64 // offered load as a fraction of saturation
	R         int     // rerun budget
	HoldMean  float64 // mean holding time, s
	Slack     float64 // latency budget slack, fraction of the diameter
	Noise     float64 // reported/delivered QoS noise (uniform ±)
	OverFrac  float64 // fraction of domains that overstate their QoS
	Over      float64 // overstatement factor
	DetectTol float64 // SLA monitoring tolerance (measured/committed − 1)
	Br        int64
	Cost      CostModel
	Seed      int64
}

// Defaults returns the default scenario parameters (topology unset).
func Defaults() Config {
	return Config{L: 4, K: 10, Requests: 2000, Load: 0.7, R: 1, HoldMean: 600, Slack: 0.2,
		Noise: 0.05, OverFrac: 0.05, Over: 0.20, DetectTol: 0.10, Br: 1000}
}

// Offer is what a domain offers for one function: committed (reported)
// QoS, the true QoS it delivers, and the auction score of its offer.
type Offer struct {
	Dom      int
	Fn       int
	TrueProc float64 // ms
	RepProc  float64 // ms (committed)
	Score    int64
	Over     bool
}

type resources struct{ cpu, mem, bw float64 }

// World is the static part of a scenario: domains, capacities, offers.
type World struct {
	G       *Graph
	Cap     []resources
	Over    []bool
	Offers  [][]*Offer // per function
	MinProc []float64  // per function, public lower bound
}

// NewWorld draws domain capacities and offers. Every function is hosted
// by min(K, N) random domains.
func NewWorld(cfg *Config, rng *rand.Rand) *World {
	g := cfg.Graph
	w := &World{G: g, Cap: make([]resources, g.N), Over: make([]bool, g.N), Offers: make([][]*Offer, len(Catalogue))}
	for d := 0; d < g.N; d++ {
		w.Cap[d] = resources{32 + 96*rng.Float64(), 64 + 448*rng.Float64(), 5000 + 15000*rng.Float64()}
		w.Over[d] = rng.Float64() < cfg.OverFrac
	}
	W := []int64{3, 2, 2, 1, 1, 1} // weights; attribute 0 is the processing latency
	var sw int64
	for _, x := range W {
		sw += x
	}
	M := cfg.Br / sw
	for f, fn := range Catalogue {
		k := cfg.K
		if k > g.N {
			k = g.N
		}
		for _, d := range rng.Perm(g.N)[:k] {
			tp := fn.ProcLo + (fn.ProcHi-fn.ProcLo)*rng.Float64()
			rp := tp * (1 + cfg.Noise*(2*rng.Float64()-1))
			if w.Over[d] {
				rp /= 1 + cfg.Over
			}
			// Normalised attributes in [0, M]: latency (lower is better)
			// and five others drawn uniformly.
			lo, hi := fn.ProcLo/(1+cfg.Over)*(1-cfg.Noise), fn.ProcHi*(1+cfg.Noise)
			x0 := int64(math.Round(float64(M) * (hi - rp) / (hi - lo)))
			s := W[0] * clamp(x0, 0, M)
			for j := 1; j < len(W); j++ {
				s += W[j] * rng.Int63n(M+1)
			}
			w.Offers[f] = append(w.Offers[f], &Offer{Dom: d, Fn: f, TrueProc: tp, RepProc: rp, Score: s, Over: w.Over[d]})
		}
		w.MinProc = append(w.MinProc, fn.ProcLo/(1+cfg.Over)*(1-cfg.Noise))
	}
	return w
}

func clamp(x, lo, hi int64) int64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

// Request is one chain request.
type Request struct {
	ID           int
	Arrive, Hold float64
	In, Out      int
	Funcs        []int
	Budget       float64 // end-to-end latency bound, ms
}

// Requests draws the arrival sequence (common to all strategies). The
// arrival rate is Load × saturation, where saturation is the rate at which
// the mean CPU demand equals the total CPU capacity.
func Requests(cfg *Config, w *World, rng *rand.Rand) []*Request {
	totCPU := 0.0
	for _, c := range w.Cap {
		totCPU += c.cpu
	}
	meanCPU := 0.0
	for _, f := range Catalogue {
		meanCPU += f.CPU
	}
	meanCPU = meanCPU / float64(len(Catalogue)) * float64(cfg.L)
	lambda := cfg.Load * totCPU / (meanCPU * cfg.HoldMean)
	g := w.G
	var out []*Request
	t := 0.0
	for i := 0; i < cfg.Requests; i++ {
		t += rng.ExpFloat64() / lambda
		q := &Request{ID: i, Arrive: t, Hold: rng.ExpFloat64() * cfg.HoldMean, In: rng.Intn(g.N), Out: rng.Intn(g.N)}
		perm := rng.Perm(len(Catalogue))
		for j := 0; j < cfg.L; j++ {
			q.Funcs = append(q.Funcs, perm[j%len(perm)])
		}
		q.Budget = g.Lat[q.In][q.Out] + cfg.Slack*float64(cfg.L)*g.Diam
		for _, f := range q.Funcs {
			q.Budget += (Catalogue[f].ProcLo + Catalogue[f].ProcHi) / 2
		}
		out = append(out, q)
	}
	return out
}

// Outcome is the fate of one request under one strategy.
type Outcome struct {
	Accepted bool
	Feasible bool    // a latency-feasible chain was found at least once
	Reruns   int     // auctions (or plans) repeated after an infeasible or failed result
	TDec     float64 // decision time, s
	Bits     int     // comparison outcomes revealed to the auctioneer
	Auctions int
	Utility  float64 // Σ score / B_r of the placed functions
	SLAOK    bool    // delivered end-to-end latency within the budget
	ResFail  int     // reservation failures (capacity taken during the decision)
	Reason   string
	alloc    []*Offer
}

// Result aggregates one strategy over one run.
type Result struct {
	Strategy string
	Out      []Outcome
	CPUUtil  float64 // time-averaged CPU utilisation of all domains
	// SLA monitoring of overstating domains (OPERA strategies).
	OverWinners, OverDetected int
	DeployToDetect            []float64
	HonestWinners, FalseFlag  int
}

// state is the dynamic part of one strategy's run.
type state struct {
	cfg  *Config
	w    *World
	free []resources
	rng  *rand.Rand
	// CPU-utilisation integral
	lastT, busyInt, used float64
	totCPU               float64
	// SLA monitoring
	deploys map[int]int
	flagged map[int]int // domain -> deployment index of the first flag
	won     map[int]bool
}

func (s *state) advance(t float64) {
	s.busyInt += s.used * (t - s.lastT)
	s.lastT = t
}

func demand(f int) resources {
	c := Catalogue[f]
	return resources{c.CPU, c.Mem, c.BW}
}

// candidates are the offers of function f whose domain has the capacity to
// host it now (a seller only bids when it can serve).
func (s *state) candidates(f int, excl map[int]bool) []*Offer {
	var out []*Offer
	d := demand(f)
	for _, o := range s.w.Offers[f] {
		fr := s.free[o.Dom]
		if excl[o.Dom] || fr.cpu < d.cpu || fr.mem < d.mem || fr.bw < d.bw {
			continue
		}
		out = append(out, o)
	}
	return out
}

// fits checks the joint demand of an allocation on the current capacity
// and returns the domains that lack capacity.
func (s *state) fits(alloc []*Offer) []int {
	need := map[int]resources{}
	for _, o := range alloc {
		d := demand(o.Fn)
		n := need[o.Dom]
		need[o.Dom] = resources{n.cpu + d.cpu, n.mem + d.mem, n.bw + d.bw}
	}
	var bad []int
	for dom, n := range need {
		fr := s.free[dom]
		if fr.cpu < n.cpu || fr.mem < n.mem || fr.bw < n.bw {
			bad = append(bad, dom)
		}
	}
	sort.Ints(bad)
	return bad
}

func (s *state) reserve(alloc []*Offer, sign float64) {
	for _, o := range alloc {
		d := demand(o.Fn)
		fr := &s.free[o.Dom]
		fr.cpu -= sign * d.cpu
		fr.mem -= sign * d.mem
		fr.bw -= sign * d.bw
		s.used += sign * d.cpu
	}
}

// chainLatency is the end-to-end latency of an allocation (ms), with the
// committed (rep) or delivered processing latency.
func (s *state) chainLatency(q *Request, alloc []*Offer, delivered bool) float64 {
	lat := s.w.G.Lat
	prev, t := q.In, 0.0
	for _, o := range alloc {
		t += lat[prev][o.Dom]
		if delivered {
			t += o.TrueProc * (1 + s.cfg.Noise*(2*s.rng.Float64()-1))
		} else {
			t += o.RepProc
		}
		prev = o.Dom
	}
	return t + lat[prev][q.Out]
}

func best(c []*Offer) *Offer {
	var b *Offer
	for _, o := range c {
		if b == nil || o.Score > b.Score || (o.Score == b.Score && o.Dom < b.Dom) {
			b = o
		}
	}
	return b
}

// rtt is the auction round-trip time: the auctioneer sits at the request's
// ingress domain, sellers at their domains.
func (s *state) rtt(q *Request, c []*Offer) float64 {
	if len(c) == 0 {
		return 0
	}
	m := 0.0
	for _, o := range c {
		m += s.w.G.Lat[q.In][o.Dom]
	}
	return (2*m/float64(len(c)) + 0.3) / 1000
}

// plan is the decision procedure of a strategy at time t; budget is the
// remaining rerun budget. It returns an allocation (nil if none was
// found) and adds its cost to out.
func (s *state) plan(strat string, q *Request, excl []map[int]bool, budget *int, out *Outcome) []*Offer {
	switch strat {
	case "M0", "M1":
		return s.planIndependent(strat == "M1", q, excl, budget, out)
	case "M2", "GREEDY", "TTP":
		return s.planSequential(strat, q, excl, budget, out)
	case "OPT":
		var a []*Offer
		d := measure(func() { a = s.planOpt(q, excl) })
		out.TDec += d + 2*s.rtt(q, s.w.Offers[q.Funcs[0]])
		if a != nil {
			out.Feasible = true
		} else {
			out.Reason = "no feasible chain"
		}
		return a
	case "RAND":
		return s.planRand(q, excl, out)
	}
	panic("chainsim: unknown strategy " + strat)
}

func measure(f func()) float64 {
	t := time.Now()
	f()
	return time.Since(t).Seconds()
}

// planIndependent is M0 (and M1 with eligibility filtering): one auction
// per function, all in parallel; if the chain violates the latency bound,
// the winner with the largest detour is excluded and its function is
// auctioned again (one rerun).
func (s *state) planIndependent(filter bool, q *Request, excl []map[int]bool, budget *int, out *Outcome) []*Offer {
	L := len(q.Funcs)
	lat := s.w.G.Lat
	cands := make([][]*Offer, L)
	elig := func(i int) []*Offer {
		c := s.candidates(q.Funcs[i], excl[i])
		if !filter {
			return c
		}
		// M1: public eligibility. The slack of the budget is shared equally
		// by the functions; a domain is eligible when its detour alone
		// fits its share.
		share := q.Budget - lat[q.In][q.Out]
		for _, f := range q.Funcs {
			share -= s.w.MinProc[f]
		}
		share /= float64(L)
		var o2 []*Offer
		for _, o := range c {
			if lat[q.In][o.Dom]+lat[o.Dom][q.Out]-lat[q.In][q.Out] <= share {
				o2 = append(o2, o)
			}
		}
		return o2
	}
	alloc := make([]*Offer, L)
	tmax := 0.0
	for i := 0; i < L; i++ {
		cands[i] = elig(i)
		if len(cands[i]) == 0 {
			out.Reason = "no candidates"
			out.TDec += tmax
			return nil
		}
		alloc[i] = best(cands[i])
		tmax = math.Max(tmax, s.cfg.Cost.Auction(len(cands[i]), s.rtt(q, cands[i])))
		out.Bits += len(cands[i]) - 1
		out.Auctions++
	}
	out.TDec += tmax
	for {
		if s.chainLatency(q, alloc, false) <= q.Budget {
			out.Feasible = true
			return alloc
		}
		if *budget <= 0 {
			out.Reason = "latency bound"
			return nil
		}
		// Exclude the winner with the largest detour and rerun its auction.
		worst, wd := -1, -1.0
		for i := range alloc {
			p, n := q.In, q.Out
			if i > 0 {
				p = alloc[i-1].Dom
			}
			if i+1 < L {
				n = alloc[i+1].Dom
			}
			if d := lat[p][alloc[i].Dom] + lat[alloc[i].Dom][n] - lat[p][n]; d > wd {
				worst, wd = i, d
			}
		}
		*budget--
		out.Reruns++
		excl[worst][alloc[worst].Dom] = true
		cands[worst] = elig(worst)
		if len(cands[worst]) == 0 {
			out.Reason = "no candidates after exclusion"
			return nil
		}
		alloc[worst] = best(cands[worst])
		out.TDec += s.cfg.Cost.Auction(len(cands[worst]), s.rtt(q, cands[worst]))
		out.Bits += len(cands[worst]) - 1
		out.Auctions++
	}
}

// planSequential is M2 (and GREEDY/TTP, the same rule in plaintext or with
// a trusted comparator): auctions in chain order, each conditioned on the
// previous winners. A domain is eligible for position i when the committed
// latency so far, its link, its own committed processing latency (checked
// by the seller itself) and the cheapest public completion of the rest of
// the chain (domain locations, who hosts what, a lower bound on processing
// latency) fit the budget. If no domain is eligible, the previous auction
// is rerun without its winner.
func (s *state) planSequential(strat string, q *Request, excl []map[int]bool, budget *int, out *Outcome) []*Offer {
	L := len(q.Funcs)
	lat := s.w.G.Lat
	alloc := make([]*Offer, L)
	acc := make([]float64, L+1)     // committed latency of positions < i, links included
	base := make([]map[int]bool, L) // exclusions from earlier failures
	for j := range excl {
		base[j] = map[int]bool{}
		for d := range excl[j] {
			base[j][d] = true
		}
	}
	cost := func(c []*Offer) float64 {
		switch strat {
		case "M2":
			return s.cfg.Cost.Auction(len(c), s.rtt(q, c))
		case "TTP":
			return s.cfg.Cost.TTPTime(len(c), s.rtt(q, c))
		}
		return 2 * s.rtt(q, c) // GREEDY: collect plaintext offers
	}
	// completion[i][dom]: cheapest public latency from a domain placed at
	// position i (its minimum processing included) to the egress.
	completion := func() []map[int]float64 {
		mc := make([]map[int]float64, L)
		for i := L - 1; i >= 0; i-- {
			mc[i] = map[int]float64{}
			for _, o := range s.candidates(q.Funcs[i], excl[i]) {
				best := math.Inf(1)
				if i == L-1 {
					best = lat[o.Dom][q.Out]
				} else {
					for e, v := range mc[i+1] {
						best = math.Min(best, lat[o.Dom][e]+v)
					}
				}
				mc[i][o.Dom] = s.w.MinProc[q.Funcs[i]] + best
			}
		}
		return mc
	}
	i := 0
	for i < L {
		prev := q.In
		if i > 0 {
			prev = alloc[i-1].Dom
		}
		mc := completion()
		var c []*Offer
		for _, o := range s.candidates(q.Funcs[i], excl[i]) {
			// The seller checks its own committed latency; the rest of
			// the condition is public.
			if acc[i]+lat[prev][o.Dom]+o.RepProc+mc[i][o.Dom]-s.w.MinProc[q.Funcs[i]] <= q.Budget {
				c = append(c, o)
			}
		}
		if len(c) == 0 {
			if i == 0 || *budget <= 0 {
				out.Reason = "no eligible domain"
				return nil
			}
			*budget--
			out.Reruns++
			for j := i; j < L; j++ { // later positions are conditioned anew
				excl[j] = map[int]bool{}
				for d := range base[j] {
					excl[j][d] = true
				}
			}
			i--
			excl[i][alloc[i].Dom] = true
			continue
		}
		o := best(c)
		out.TDec += cost(c)
		if OPERA(strat) {
			out.Bits += len(c) - 1
		}
		out.Auctions++
		next := acc[i] + lat[prev][o.Dom] + o.RepProc
		if next+mc[i][o.Dom]-s.w.MinProc[q.Funcs[i]] > q.Budget {
			// The opened latency of the winner breaks the bound: rerun.
			if *budget <= 0 {
				out.Reason = "latency bound"
				return nil
			}
			*budget--
			out.Reruns++
			excl[i][o.Dom] = true
			continue
		}
		alloc[i] = o
		acc[i+1] = next
		i++
	}
	out.Feasible = true
	return alloc
}

// label is a partial chain of the OPT dynamic program.
type label struct {
	lat, util float64
	o         *Offer
	parent    *label
}

// planOpt maximises the total score subject to the latency bound and the
// joint capacity, by a label-setting dynamic program over the chain
// positions with Pareto pruning (exact for the latency constraint; a joint
// capacity conflict is resolved by excluding the conflicting domain from
// the later position and solving again).
func (s *state) planOpt(q *Request, excl []map[int]bool) []*Offer {
	L := len(q.Funcs)
	lat := s.w.G.Lat
	rest := make([]float64, L+1)
	for i := L - 1; i >= 0; i-- {
		rest[i] = rest[i+1] + s.w.MinProc[q.Funcs[i]]
	}
	ex := make([]map[int]bool, L)
	for i := range ex {
		ex[i] = map[int]bool{}
		for d := range excl[i] {
			ex[i][d] = true
		}
	}
	for attempt := 0; attempt <= L; attempt++ {
		prev := []*label{{lat: 0, util: 0}}
		for i := 0; i < L; i++ {
			byDom := map[int][]*label{}
			for _, o := range s.candidates(q.Funcs[i], ex[i]) {
				for _, p := range prev {
					from := q.In
					if p.o != nil {
						from = p.o.Dom
					}
					l := p.lat + lat[from][o.Dom] + o.RepProc
					if l+rest[i+1]+lat[o.Dom][q.Out] > q.Budget {
						continue
					}
					byDom[o.Dom] = append(byDom[o.Dom], &label{l, p.util + float64(o.Score), o, p})
				}
			}
			prev = prev[:0]
			for _, ls := range byDom {
				prev = append(prev, pareto(ls)...)
			}
			if len(prev) == 0 {
				return nil
			}
		}
		var bestL *label
		for _, l := range prev {
			if l.lat+lat[l.o.Dom][q.Out] <= q.Budget && (bestL == nil || l.util > bestL.util) {
				bestL = l
			}
		}
		if bestL == nil {
			return nil
		}
		alloc := make([]*Offer, L)
		for i, l := L-1, bestL; i >= 0; i, l = i-1, l.parent {
			alloc[i] = l.o
		}
		bad := s.fits(alloc)
		if len(bad) == 0 {
			return alloc
		}
		// Exclude the first conflicting domain from its last position.
		for i := L - 1; i >= 0; i-- {
			if alloc[i].Dom == bad[0] {
				ex[i][bad[0]] = true
				break
			}
		}
	}
	return nil
}

// pareto keeps the labels not dominated in (lower latency, higher utility).
func pareto(ls []*label) []*label {
	sort.Slice(ls, func(a, b int) bool {
		if ls[a].lat != ls[b].lat {
			return ls[a].lat < ls[b].lat
		}
		return ls[a].util > ls[b].util
	})
	var out []*label
	bu := math.Inf(-1)
	for _, l := range ls {
		if l.util > bu {
			out = append(out, l)
			bu = l.util
		}
	}
	return out
}

// planRand draws a random feasible placement (up to 100 attempts).
func (s *state) planRand(q *Request, excl []map[int]bool, out *Outcome) []*Offer {
	L := len(q.Funcs)
	c := make([][]*Offer, L)
	for i := range c {
		c[i] = s.candidates(q.Funcs[i], excl[i])
		if len(c[i]) == 0 {
			out.Reason = "no candidates"
			return nil
		}
	}
	out.TDec += 2 * s.rtt(q, c[0])
	for try := 0; try < 100; try++ {
		alloc := make([]*Offer, L)
		for i := range alloc {
			alloc[i] = c[i][s.rng.Intn(len(c[i]))]
		}
		if s.chainLatency(q, alloc, false) <= q.Budget && len(s.fits(alloc)) == 0 {
			out.Feasible = true
			return alloc
		}
	}
	out.Reason = "no feasible random placement"
	return nil
}

// event queue
type event struct {
	t    float64
	kind int // 0 arrival, 1 decision, 2 departure
	q    *Request
	seq  int
}
type evq []*event

func (h evq) Len() int { return len(h) }
func (h evq) Less(i, j int) bool {
	if h[i].t != h[j].t {
		return h[i].t < h[j].t
	}
	return h[i].seq < h[j].seq
}
func (h evq) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *evq) Push(x interface{}) { *h = append(*h, x.(*event)) }
func (h *evq) Pop() interface{} {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// Run simulates one strategy over a request sequence.
func Run(cfg *Config, w *World, reqs []*Request, strat string, seed int64) *Result {
	s := &state{cfg: cfg, w: w, free: append([]resources(nil), w.Cap...), rng: rand.New(rand.NewSource(seed)),
		deploys: map[int]int{}, flagged: map[int]int{}, won: map[int]bool{}}
	for _, c := range w.Cap {
		s.totCPU += c.cpu
	}
	res := &Result{Strategy: strat, Out: make([]Outcome, len(reqs))}
	type pending struct {
		alloc  []*Offer
		excl   []map[int]bool
		budget int
	}
	pend := map[int]*pending{}
	h := &evq{}
	seq := 0
	push := func(t float64, kind int, q *Request) {
		seq++
		heap.Push(h, &event{t, kind, q, seq})
	}
	for _, q := range reqs {
		push(q.Arrive, 0, q)
	}
	decide := func(t float64, q *Request, p *pending) {
		out := &res.Out[q.ID]
		t0 := out.TDec
		p.alloc = s.plan(strat, q, p.excl, &p.budget, out)
		if p.alloc == nil {
			return // rejected at decision time; nothing reserved
		}
		push(t+out.TDec-t0, 1, q)
	}
	var end float64
	for h.Len() > 0 {
		ev := heap.Pop(h).(*event)
		s.advance(ev.t)
		end = ev.t
		q := ev.q
		out := &res.Out[q.ID]
		switch ev.kind {
		case 0:
			p := &pending{excl: make([]map[int]bool, len(q.Funcs)), budget: cfg.R}
			for i := range p.excl {
				p.excl[i] = map[int]bool{}
			}
			pend[q.ID] = p
			decide(ev.t, q, p)
		case 1:
			p := pend[q.ID]
			if bad := s.fits(p.alloc); len(bad) > 0 {
				out.ResFail++
				if p.budget <= 0 {
					out.Reason = "reservation failed"
					continue
				}
				p.budget--
				out.Reruns++
				for i, o := range p.alloc {
					for _, d := range bad {
						if o.Dom == d {
							p.excl[i][d] = true
						}
					}
				}
				decide(ev.t, q, p)
				continue
			}
			s.reserve(p.alloc, 1)
			out.Accepted, out.alloc = true, p.alloc
			for _, o := range p.alloc {
				out.Utility += float64(o.Score) / float64(cfg.Br)
			}
			out.SLAOK = s.chainLatency(q, p.alloc, true) <= q.Budget
			s.monitor(p.alloc, res)
			push(ev.t+q.Hold, 2, q)
		case 2:
			s.reserve(out.alloc, -1)
		}
	}
	if end > 0 && s.totCPU > 0 {
		res.CPUUtil = s.busyInt / (s.totCPU * end)
	}
	for d := range s.won {
		if w.Over[d] {
			res.OverWinners++
			if k, ok := s.flagged[d]; ok {
				res.OverDetected++
				res.DeployToDetect = append(res.DeployToDetect, float64(k))
			}
		} else {
			res.HonestWinners++
			if _, ok := s.flagged[d]; ok {
				res.FalseFlag++
			}
		}
	}
	return res
}

// monitor is SLA accountability: after deployment the buyer measures the
// delivered processing latency and compares it with the committed value it
// opened from the winner's offer; a domain is flagged when the measurement
// exceeds the commitment by more than the tolerance.
func (s *state) monitor(alloc []*Offer, res *Result) {
	for _, o := range alloc {
		s.won[o.Dom] = true
		s.deploys[o.Dom]++
		meas := o.TrueProc * (1 + s.cfg.Noise*(2*s.rng.Float64()-1))
		if _, ok := s.flagged[o.Dom]; !ok && meas > o.RepProc*(1+s.cfg.DetectTol) {
			s.flagged[o.Dom] = s.deploys[o.Dom]
		}
	}
}

// Summary is the per-run aggregate of one strategy.
type Summary struct {
	AR, FR, Reruns, TDecP50, TDecP95, SLA, Bits, Utility, CPUUtil, ResFail float64
	OverDetect, DeployToDetect, FalseFlag                                  float64
}

// Summarise reduces a result.
func Summarise(r *Result) Summary {
	var s Summary
	n := float64(len(r.Out))
	var tdec, bits []float64
	acc := 0.0
	for _, o := range r.Out {
		if o.Accepted {
			acc++
			s.Utility += o.Utility
			bits = append(bits, float64(o.Bits))
			if o.SLAOK {
				s.SLA++
			}
		}
		if o.Feasible {
			s.FR++
		}
		s.Reruns += float64(o.Reruns)
		s.ResFail += float64(o.ResFail)
		tdec = append(tdec, o.TDec)
	}
	s.AR, s.FR, s.Reruns, s.ResFail = acc/n, s.FR/n, s.Reruns/n, s.ResFail/n
	if acc > 0 {
		s.SLA /= acc
	}
	sort.Float64s(tdec)
	s.TDecP50, s.TDecP95 = quant(tdec, 0.5), quant(tdec, 0.95)
	s.Bits = mean(bits)
	s.CPUUtil = r.CPUUtil
	s.OverDetect, s.DeployToDetect, s.FalseFlag = math.NaN(), math.NaN(), math.NaN()
	if r.OverWinners > 0 {
		s.OverDetect = float64(r.OverDetected) / float64(r.OverWinners)
	}
	if len(r.DeployToDetect) > 0 {
		x := append([]float64(nil), r.DeployToDetect...)
		sort.Float64s(x)
		s.DeployToDetect = quant(x, 0.5)
	}
	if r.HonestWinners > 0 {
		s.FalseFlag = float64(r.FalseFlag) / float64(r.HonestWinners)
	}
	return s
}

func quant(x []float64, q float64) float64 {
	if len(x) == 0 {
		return math.NaN()
	}
	pos := q * float64(len(x)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	return x[lo] + (x[hi]-x[lo])*(pos-float64(lo))
}

func mean(x []float64) float64 {
	if len(x) == 0 {
		return math.NaN()
	}
	s := 0.0
	for _, v := range x {
		s += v
	}
	return s / float64(len(x))
}

// Scenario runs every strategy on the same world and request sequence.
func Scenario(cfg *Config, strategies []string) (map[string]*Result, error) {
	if cfg.Graph == nil || cfg.L < 1 || cfg.Requests < 1 {
		return nil, fmt.Errorf("chainsim: incomplete configuration")
	}
	rng := rand.New(rand.NewSource(cfg.Seed))
	w := NewWorld(cfg, rng)
	reqs := Requests(cfg, w, rng)
	out := map[string]*Result{}
	for i, st := range strategies {
		out[st] = Run(cfg, w, reqs, st, cfg.Seed*31+int64(i))
	}
	return out, nil
}
