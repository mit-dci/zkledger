package experiment

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"opera-sim/internal/metrics"
	"opera-sim/internal/protocol"
	"opera-sim/internal/simnet"
	"opera-sim/internal/stats"
)

// Env is the output side of one invocation: a log sink per configuration
// and the shared summary file.
type Env struct {
	O       Options
	RunID   string
	mu      sync.Mutex
	summary *csv.Writer
	sumFile *os.File
	cols    []string
}

// NewEnv prepares the output directory.
func NewEnv(o Options) (*Env, error) {
	if o.OutDir == "" {
		o.OutDir = "results"
	}
	if err := os.MkdirAll(filepath.Join(o.OutDir, "logs"), 0o755); err != nil {
		return nil, err
	}
	e := &Env{O: o, RunID: fmt.Sprintf("sim-%d", time.Now().Unix())}
	path := filepath.Join(o.OutDir, "summary.csv")
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	e.sumFile, e.summary = f, csv.NewWriter(f)
	e.cols = []string{"config_id", "exp", "kind", "metric", "value", "ci_lo", "ci_hi", "n", "note"}
	if os.IsNotExist(statErr) {
		e.summary.Write(e.cols)
	}
	return e, nil
}

// Close flushes the summary.
func (e *Env) Close() error {
	e.summary.Flush()
	return e.sumFile.Close()
}

// Sink opens the log of one configuration.
func (e *Env) Sink(id string) (*metrics.Sink, error) {
	return metrics.Open(filepath.Join(e.O.OutDir, "logs", id+".csv"))
}

// Put writes one summary line and echoes it.
func (e *Env) Put(p Plan, metric string, v, lo, hi float64, n int, note string) {
	e.put(p, metric, v, lo, hi, n, note, true)
}

// putQuiet writes one summary line without echoing it.
func (e *Env) putQuiet(p Plan, metric string, v, lo, hi float64, n int, note string) {
	e.put(p, metric, v, lo, hi, n, note, false)
}

func (e *Env) put(p Plan, metric string, v, lo, hi float64, n int, note string, echo bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f := func(x float64) string { return strconv.FormatFloat(x, 'g', 6, 64) }
	e.summary.Write([]string{p.ID, p.Exp, p.Kind, metric, f(v), f(lo), f(hi), strconv.Itoa(n), note})
	e.summary.Flush()
	if !echo {
		return
	}
	if lo == lo && hi == hi && (lo != 0 || hi != 0) { // not NaN, not empty
		fmt.Printf("  %-34s %12.6g  [%.6g, %.6g]  n=%d %s\n", metric, v, lo, hi, n, note)
	} else {
		fmt.Printf("  %-34s %12.6g  n=%d %s\n", metric, v, n, note)
	}
}

// Labels for a plan.
func (e *Env) Labels(p Plan) metrics.Labels {
	return metrics.Labels{RunID: e.RunID, ConfigID: p.ID}
}

// NewSetup creates the setup of one restart.
func (e *Env) NewSetup(p Plan, cfg *protocol.Config, k, restart int, sink *metrics.Sink) (*protocol.Setup, error) {
	lab := e.Labels(p)
	lab.Restart = restart
	return protocol.NewSetup(cfg, k, protocol.SetupOptions{
		KeyCache: e.O.KeyCache, Corrupt: protocol.SetupCorruption(cfg, restart),
		Sink: sink, Labels: lab, Workers: e.O.Workers,
	})
}

// Run dispatches a plan.
func (e *Env) Run(p Plan) error {
	if p.Skip != "" {
		fmt.Printf("%s: skipped: %s\n", p.ID, p.Skip)
		e.Put(p, "skipped", 0, 0, 0, 0, p.Skip)
		return nil
	}
	fmt.Printf("%s (%s, %s): %s\n", p.ID, p.Exp, p.Kind, describe(p))
	switch p.Kind {
	case "auction", "frr":
		return e.runAuctions(p)
	case "metamorphic":
		return e.runMetamorphic(p)
	case "edge":
		return e.runEdge(p)
	case "micro":
		return e.runMicro(p)
	case "keys":
		return e.runKeys(p)
	case "amortise":
		return e.runAmortise(p)
	case "concurrent", "shared-sellers":
		return e.runConcurrent(p)
	case "abort":
		return e.runAbortReruns(p)
	case "lengths":
		return e.runLengths(p)
	case "timing":
		return e.runTiming(p)
	case "timing-micro":
		return e.runTimingMicro(p)
	case "distinguisher":
		return e.runDistinguisher(p)
	case "chain":
		return e.runChain(p)
	}
	return fmt.Errorf("%s: unknown kind %q", p.ID, p.Kind)
}

func describe(p Plan) string {
	if p.Cfg == nil {
		return ""
	}
	c := p.Cfg
	s := fmt.Sprintf("%s %s k=%d d=%d w=%d |N|=%d B_r=%d %s rtt=%.1fms", c.Version.Name, c.Tournament, c.K, c.D, c.Width(), c.Bits, c.Br, c.Workload, 2*float64(c.Net.Default.OneWay)/1e6)
	if c.Fault != "" {
		s += " fault=" + c.Fault
	}
	return s + fmt.Sprintf(" auctions=%d×%d", p.Restarts, p.Auctions)
}

// Collect gathers the results of a configuration.
type Collect struct {
	Res []*protocol.Result
	St  []*protocol.Setup
}

// auctions runs restarts × auctions of one configuration.
func (e *Env) auctions(p Plan, cfg *protocol.Config, each func(r *protocol.Result)) (*Collect, error) {
	sink, err := e.Sink(p.ID)
	if err != nil {
		return nil, err
	}
	defer sink.Close()
	c := &Collect{}
	for r := 0; r < p.Restarts; r++ {
		st, err := e.NewSetup(p, cfg, cfg.K, r, sink)
		if err != nil {
			return nil, err
		}
		c.St = append(c.St, st)
		for a := 0; a < p.Auctions; a++ {
			res, err := protocol.RunAuction(cfg, st, r, a, protocol.RunOptions{Sink: sink, Labels: e.Labels(p)})
			if err != nil {
				return nil, err
			}
			if e.O.Verbose {
				fmt.Printf("    r%d a%d: completed=%v winner=%d expected=%d total=%v %s\n", r, a, res.Completed, res.Winner, res.Expected, res.Total, abortNote(res))
			}
			c.Res = append(c.Res, res)
			if each != nil {
				each(res)
			}
		}
		sink.Write(metrics.Resources(metrics.Labels{RunID: e.RunID, ConfigID: p.ID, Restart: r, Auction: -1}, "process", "process", "resources"))
	}
	return c, nil
}

func abortNote(r *protocol.Result) string {
	if !r.Aborted {
		if r.Err != nil {
			return "error: " + r.Err.Error()
		}
		return ""
	}
	return fmt.Sprintf("aborted %s/%s blame=%s", r.Phase, r.Check, protocol.PartyName(simnet.PartyID(r.Blame)))
}

func secs(d []time.Duration) []float64 {
	out := make([]float64, len(d))
	for i, x := range d {
		out[i] = x.Seconds()
	}
	return out
}

// putTimes writes median, p95 and a bootstrap CI of the median.
func (e *Env) putTimes(p Plan, name string, d []time.Duration) {
	if len(d) == 0 {
		return
	}
	x := secs(d)
	rng := protocol.NewRand(1)
	lo, hi := stats.BootstrapCI(x, stats.Median, 2000, 0.05, rng)
	e.Put(p, name+".median_s", stats.Median(x), lo, hi, len(x), "")
	e.Put(p, name+".p95_s", stats.Quantile(x, 0.95), 0, 0, len(x), "")
}

// putRate writes a proportion with its Wilson interval.
func (e *Env) putRate(p Plan, name string, succ, n int, note string) {
	if n == 0 {
		return
	}
	lo, hi := stats.Wilson(succ, n, 1.96)
	e.Put(p, name, float64(succ)/float64(n), lo, hi, n, note)
}

// runAuctions is the generic run (E1.1, E1.2, E1.5, E2.x, E3.2, E3.3,
// E4.x, E5.x, E6.2, E6.4, E7.1, E8.1, E8.2).
func (e *Env) runAuctions(p Plan) error {
	cfg := p.Cfg
	c, err := e.auctions(p, cfg, nil)
	if err != nil {
		return err
	}
	e.summarise(p, c)
	return nil
}

func (e *Env) summarise(p Plan, c *Collect) {
	cfg := p.Cfg
	var total, offers, rounds, verify, cert, maxWait []time.Duration
	completed, correct, aborted, errs := 0, 0, 0, 0
	certBytes := 0
	for _, r := range c.Res {
		if r.Err != nil {
			errs++
		}
		if r.Completed {
			completed++
			total = append(total, r.Total)
			offers = append(offers, r.Offers)
			rounds = append(rounds, r.Rounds)
			verify = append(verify, r.Verify)
			cert = append(cert, r.Cert)
			certBytes = r.CertBytes
		}
		if r.Correct() {
			correct++
		}
		if r.Aborted {
			aborted++
		}
		maxWait = append(maxWait, r.MaxWait)
	}
	n := len(c.Res)
	e.putRate(p, "completed", completed, n, "")
	e.putRate(p, "winner_match", correct, n, "winner equals the plaintext (V0) winner on the admitted set")
	if errs > 0 {
		e.Put(p, "errors", float64(errs), 0, 0, n, "simulation errors")
	}
	if cfg.Fault != "" {
		e.faultSummary(p, c)
	} else if aborted > 0 {
		e.putRate(p, "aborted", aborted, n, "aborts in an honest configuration")
	}
	e.putTimes(p, "T_auc", total)
	e.putTimes(p, "T_offer", offers)
	e.putTimes(p, "T_rounds", rounds)
	e.putTimes(p, "T_verify", verify)
	e.putTimes(p, "T_cert", cert)
	if certBytes > 0 {
		e.Put(p, "cert_bytes", float64(certBytes), 0, 0, 1, "")
	}
	if len(c.St) > 0 {
		var setup []time.Duration
		for _, st := range c.St {
			setup = append(setup, st.Elapsed)
		}
		e.putTimes(p, "T_setup", setup)
	}
	if p.Kind == "frr" {
		e.frrSummary(p, maxWait)
	}
}

// frrSummary derives the false-rejection rate as a function of the
// participant timeout from the longest timeout-governed wait of each
// honest auction (run with a long timeout): FRR(T) = P(max wait > T).
func (e *Env) frrSummary(p Plan, maxWait []time.Duration) {
	x := secs(maxWait)
	e.Put(p, "max_wait.median_s", stats.Median(x), 0, 0, len(x), "")
	e.Put(p, "max_wait.p99_s", stats.Quantile(x, 0.99), 0, 0, len(x), "")
	e.Put(p, "max_wait.max_s", stats.Quantile(x, 1), 0, 0, len(x), "")
	for _, T := range []float64{0.5, 1, 2, 5, 10, 30, 60, 120} {
		k := 0
		for _, v := range x {
			if v > T {
				k++
			}
		}
		e.putRate(p, fmt.Sprintf("frr@T=%gs", T), k, len(x), "fraction of honest auctions that a participant timeout T would abort")
	}
}

// faultSummary reports detection, attribution, time to rejection and the
// wasted honest work of a violation class (E8.1).
func (e *Env) faultSummary(p Plan, c *Collect) {
	inj, det, attr := 0, 0, 0
	var ttr, waste []time.Duration
	var flood []float64
	for _, r := range c.Res {
		f := r.Fault
		if !r.Injected {
			continue
		}
		inj++
		d, blamed, at, _ := r.Detection(f)
		if p.Cfg.Fault == "A30" { // not a violation: must not be rejected
			if r.Completed && r.Correct() {
				det++ // counted as "correctly accepted"
			}
			continue
		}
		if d {
			det++
			if blamed == f.Attacker {
				attr++
			}
			ttr = append(ttr, at-r.InjectAt)
			waste = append(waste, r.Waste)
		}
		if r.InvalidSent > 0 {
			flood = append(flood, float64(r.RejectCPU)/float64(r.InvalidSent)/1e9)
		}
	}
	if p.Cfg.Fault == "A30" {
		e.putRate(p, "A30.accepted", det, inj, "delay below the timeout must not cause a rejection")
		return
	}
	e.putRate(p, "injected", inj, len(c.Res), "attack condition met")
	e.putRate(p, "detection_rate", det, inj, "")
	e.putRate(p, "attribution_accuracy", attr, det, "blamed party = attacker")
	e.putTimes(p, "TTR", ttr)
	e.putTimes(p, "waste_cpu", waste)
	if len(flood) > 0 {
		e.Put(p, "reject_cpu_per_invalid_offer_s", stats.Mean(flood), 0, 0, len(flood), "auctioneer CPU per rejected offer (griefing cost)")
	}
}

func maxi(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func sortedKeys(m map[string]int) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
