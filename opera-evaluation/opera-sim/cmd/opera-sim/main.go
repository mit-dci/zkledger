// Command opera-sim runs the OPERA evaluation experiments in a
// virtual-time simulator with real BGN (PBC), ristretto255 and Ed25519
// cryptography.
//
//	opera-sim matrix  [flags]   run rows of experiment_matrix.csv
//	opera-sim run     [flags]   run one configuration given by flags
//	opera-sim micro   [flags]   E3.1 micro-benchmarks
//	opera-sim attack  [flags]   every applicable violation class A01–A30
//	opera-sim chain   [flags]   E10.1 chain-level simulation
//	opera-sim list    [flags]   show how the matrix rows map to runs
//	opera-sim figure  <name>    run the experiments of one paper figure and draw it
//
// Every run writes operabench-schema logs to <out>/logs/<config_id>.csv
// (read them with analysis/aggregate.py) and one line per metric to
// <out>/summary.csv.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"opera-sim/internal/bgn"
	"opera-sim/internal/experiment"
	"opera-sim/internal/figures"
	"opera-sim/internal/protocol"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: opera-sim <command> [flags]

commands:
  matrix   run rows of experiment_matrix.csv (filters: --exp, --config, --priority)
  run      run one configuration from flags (every factor of the matrix)
  micro    E3.1 micro-benchmarks of primitives and proofs
  attack   inject every applicable violation class A01–A30 into one version
  chain    E10.1 chain-level simulation (M0/M1/M2 vs OPT/GREEDY/TTP/RAND)
  list     print the plan of every matrix row (what runs, what is skipped)
  figure   run the experiments behind one figure or table of the paper and draw it
           ("opera-sim figure list" maps every figure to its code and configurations)

run "opera-sim <command> -h" for the flags of a command.
`)
	os.Exit(2)
}

// common registers the flags shared by every command.
func common(fs *flag.FlagSet) func() experiment.Options {
	out := fs.String("out", "results", "output directory")
	scale := fs.Float64("scale", 1, "multiply auctions per restart by this factor")
	maxA := fs.Int("max-auctions", 0, "cap auctions per restart (0 = none)")
	maxR := fs.Int("max-restarts", 0, "cap restarts (0 = none)")
	bits := fs.Int("bits", 0, "override the modulus size |N| in bits (0 = row value)")
	keys := fs.String("key-cache", "", "directory of cached seller keys (reused across restarts and runs)")
	arm := fs.Float64("arm-slowdown", 0, "measured arm64/x86 CPU-time ratio for arm64 seller rows (0 = skip them)")
	region := fs.String("region-rtt", "", "JSON file with a measured region RTT matrix in ms (T3 rows)")
	timeout := fs.Duration("timeout", 0, "participant timeout (0 = default 120s)")
	seed := fs.Int64("seed", 1, "base seed")
	member := fs.String("member", "full", "group-membership check on decode: full, curve or none")
	cbsgs := fs.Bool("const-bsgs", false, "constant-time BSGS extraction")
	workers := fs.Int("workers", 0, "parallel key generation workers (0 = GOMAXPROCS)")
	cost := fs.String("cost-model", "", "E10.1: JSON decision-time model (empty: calibrate by simulated auctions)")
	table := fs.String("cost-table", "", "JSON {step: seconds}: charge fixed durations for these steps (isolates network effects)")
	topo := fs.String("topology-dir", "", "E10.1: directory with Topology Zoo files zoo-A.gml, zoo-B.gml")
	calib := fs.Int("calibrate", 2, "E10.1: auctions per calibration point")
	verbose := fs.Bool("v", false, "print every auction")
	return func() experiment.Options {
		m, err := bgn.ParseMembership(*member)
		if err != nil {
			fatal(err)
		}
		return experiment.Options{OutDir: *out, Scale: *scale, MaxAuctions: *maxA, MaxRestarts: *maxR, Bits: *bits,
			KeyCache: *keys, ArmSlowdown: *arm, RegionRTT: *region, Timeout: *timeout, Seed: *seed, Member: m,
			ConstBSGS: *cbsgs, Workers: *workers, CostModel: *cost, CostTable: *table, TopologyDir: *topo, Calibrate: *calib, Verbose: *verbose}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "opera-sim:", err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "matrix", "list":
		cmdMatrix(cmd, args)
	case "run":
		cmdRun(args)
	case "micro":
		cmdMicro(args)
	case "attack":
		cmdAttack(args)
	case "chain":
		cmdChain(args)
	case "figure", "figures":
		cmdFigure(args)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "opera-sim: unknown command %q\n", cmd)
		usage()
	}
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func match(v string, pats []string, prefix bool) bool {
	if len(pats) == 0 {
		return true
	}
	for _, p := range pats {
		if v == p || (prefix && strings.HasPrefix(v, p+".")) || (prefix && strings.HasPrefix(v, p+"-")) {
			return true
		}
	}
	return false
}

func cmdMatrix(cmd string, args []string) {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	opts := common(fs)
	path := fs.String("matrix", "../experiment_matrix.csv", "experiment matrix")
	exps := fs.String("exp", "", "comma-separated experiments or prefixes (E2.1, E4, …)")
	cfgs := fs.String("config", "", "comma-separated config_ids")
	prio := fs.String("priority", "", "comma-separated priorities (P1, P2, P3)")
	dry := fs.Bool("dry-run", cmd == "list", "print the plans without running them")
	keepGoing := fs.Bool("keep-going", false, "continue after a failed configuration")
	fs.Parse(args)
	o := opts()
	rows, err := experiment.LoadMatrix(*path)
	if err != nil {
		fatal(err)
	}
	var plans []experiment.Plan
	for _, r := range rows {
		if !match(r["exp"], split(*exps), true) || !match(r["config_id"], split(*cfgs), false) || !match(r["priority"], split(*prio), false) {
			continue
		}
		plans = append(plans, experiment.PlanRow(r, o))
	}
	if len(plans) == 0 {
		fatal(fmt.Errorf("no matrix row matches the filters"))
	}
	if *dry {
		listPlans(plans)
		return
	}
	env, err := experiment.NewEnv(o)
	if err != nil {
		fatal(err)
	}
	defer env.Close()
	failed := 0
	t0 := time.Now()
	for i, p := range plans {
		fmt.Printf("[%d/%d] ", i+1, len(plans))
		if err := env.Run(p); err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "%s: %v\n", p.ID, err)
			if !*keepGoing {
				os.Exit(1)
			}
		}
	}
	fmt.Printf("done: %d configurations, %d failed, %v; summary in %s/summary.csv, logs in %s/logs/\n",
		len(plans), failed, time.Since(t0).Round(time.Second), o.OutDir, o.OutDir)
	if failed > 0 {
		os.Exit(1)
	}
}

func listPlans(plans []experiment.Plan) {
	byKind := map[string]int{}
	skipped := map[string]int{}
	est := 0.0
	for _, p := range plans {
		if p.Skip != "" {
			skipped[p.Skip]++
			fmt.Printf("%-12s %-6s skip: %s\n", p.ID, p.Exp, p.Skip)
			continue
		}
		byKind[p.Kind]++
		s, _ := strconv.ParseFloat(p.Row["est_s_per_auction"], 64)
		est += s * float64(p.Auctions*p.Restarts*maxi(1, p.Concurrent))
		fmt.Printf("%-12s %-6s %-14s auctions=%d×%d", p.ID, p.Exp, p.Kind, p.Restarts, p.Auctions)
		if p.Cfg != nil {
			c := p.Cfg
			fmt.Printf(" %s %s k=%d d=%d w=%d |N|=%d", c.Version.Name, c.Tournament, c.K, c.D, c.Width(), c.Bits)
			if c.Fault != "" {
				fmt.Printf(" fault=%s", c.Fault)
			}
		}
		fmt.Println()
	}
	fmt.Printf("\n%d rows: ", len(plans))
	var ks []string
	for k := range byKind {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		fmt.Printf("%s=%d ", k, byKind[k])
	}
	n := 0
	for _, v := range skipped {
		n += v
	}
	fmt.Printf("skipped=%d\nmatrix estimate for the runnable rows at this scale: %.1f CPU-hours (est_s_per_auction column, 3072-bit)\n", n, est/3600)
}

func maxi(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// rowFlags registers the matrix columns as flags and returns a builder.
func rowFlags(fs *flag.FlagSet, exp, version string) func() experiment.Row {
	cols := []struct{ name, def, help string }{
		{"id", "", "config_id (default: derived from the flags)"},
		{"exp", exp, "experiment id; selects the procedure (E1.3 metamorphic, E1.4 edge cases, E6.1 concurrency, E8.4 aborts, E9.x leakage, …)"},
		{"version", version, "V0, V1-w, V2-w, V3-w, V2/-tok, V2/-xk, V2/-in, Vx-Ideal"},
		{"tournament", "LIN", "LIN or BKT"},
		{"k", "10", "sellers"},
		{"d", "6", "attributes"},
		{"w", "32", "comparison width (bits)"},
		{"modulus-bits", "3072", "|N| in bits"},
		{"br", "1000", "score bound B_r"},
		{"amax", "8", "mask bound A_max (= E_max)"},
		{"workload", "uniform", "uniform, skewed, clustered, adversarial-close, trace"},
		{"rtt-ms", "0.3", "round-trip time"},
		{"jitter", "0", "jitter (% of the delay)"},
		{"loss", "0", "loss (%)"},
		{"bw", "10000", "bandwidth (Mbit/s)"},
		{"cores", "2", "cores per party"},
		{"concurrent", "1", "concurrent auctions (E6.1/E6.3)"},
		{"seller-hw", "x86", "x86 or arm64 (needs --arm-slowdown)"},
		{"f-malicious", "0", "% of sellers that abort (E8.4)"},
		{"violation", "", "violation class A01–A30"},
		{"auctions", "5", "auctions per restart"},
		{"restarts", "1", "restarts (fresh setup each)"},
		{"testbed", "T1", "T3 uses the region RTT matrix"},
		{"notes", "", "matrix notes (e.g. \"metamorphic M2\", \"benign profile loss1\", \"topology=waxman50 L=4\")"},
	}
	vals := map[string]*string{}
	for _, c := range cols {
		vals[c.name] = fs.String(c.name, c.def, c.help)
	}
	key := map[string]string{"modulus-bits": "modulus_bits", "br": "B_r", "amax": "A_max", "rtt-ms": "rtt_ms", "jitter": "jitter_pct",
		"loss": "loss_pct", "bw": "bw_mbps", "seller-hw": "seller_hw", "f-malicious": "f_malicious_pct",
		"auctions": "auctions_per_restart", "id": "config_id"}
	return func() experiment.Row {
		r := experiment.Row{}
		for n, v := range vals {
			k := n
			if kk, ok := key[n]; ok {
				k = kk
			}
			r[k] = *v
		}
		if r["config_id"] == "" {
			r["config_id"] = fmt.Sprintf("%s-%s-%s-k%s-b%s", r["exp"], strings.ReplaceAll(r["version"], "/", ""), r["tournament"], r["k"], r["modulus_bits"])
			if r["violation"] != "" {
				r["config_id"] += "-" + r["violation"]
			}
		}
		return r
	}
}

func runOne(o experiment.Options, rows ...experiment.Row) {
	env, err := experiment.NewEnv(o)
	if err != nil {
		fatal(err)
	}
	defer env.Close()
	for _, r := range rows {
		if err := env.Run(experiment.PlanRow(r, o)); err != nil {
			fatal(err)
		}
	}
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	opts := common(fs)
	row := rowFlags(fs, "E2.1", "V2-32")
	fs.Parse(args)
	runOne(opts(), row())
}

func cmdMicro(args []string) {
	fs := flag.NewFlagSet("micro", flag.ExitOnError)
	opts := common(fs)
	row := rowFlags(fs, "E3.1", "micro")
	fs.Parse(args)
	r := row()
	r["version"] = "micro"
	if r["exp"] != "E7.2" && r["exp"] != "E7.3" {
		r["exp"] = "E3.1"
	}
	runOne(opts(), r)
}

func cmdAttack(args []string) {
	fs := flag.NewFlagSet("attack", flag.ExitOnError)
	opts := common(fs)
	row := rowFlags(fs, "E8.1", "V2-16")
	only := fs.String("only", "", "comma-separated violation classes (default: all that apply)")
	fs.Parse(args)
	base := row()
	v, err := protocol.ParseVersion(base["version"])
	if err != nil {
		fatal(err)
	}
	var rows []experiment.Row
	for _, f := range protocol.AllFaults() {
		if !protocol.FaultApplies(f, v) || !match(f, split(*only), false) {
			continue
		}
		r := experiment.Row{}
		for k, x := range base {
			r[k] = x
		}
		r["violation"] = f
		r["config_id"] = fmt.Sprintf("E8.1-%s-%s-k%s", strings.ReplaceAll(base["version"], "/", ""), f, base["k"])
		rows = append(rows, r)
	}
	runOne(opts(), rows...)
}

func cmdChain(args []string) {
	fs := flag.NewFlagSet("chain", flag.ExitOnError)
	opts := common(fs)
	row := rowFlags(fs, "E10.1", "sim")
	topo := fs.String("topology", "waxman50", "waxman<N> or a Topology Zoo name (zoo-A, zoo-B; see --topology-dir)")
	L := fs.Int("L", 4, "chain length")
	fs.Parse(args)
	r := row()
	r["version"] = "sim"
	r["exp"] = "E10.1"
	r["notes"] = fmt.Sprintf("topology=%s L=%d", *topo, *L)
	if r["config_id"] == "" || strings.HasPrefix(r["config_id"], "E10.1-sim") {
		r["config_id"] = fmt.Sprintf("E10.1-%s-L%d", *topo, *L)
	}
	runOne(opts(), r)
}

// cmdFigure runs the experiments behind one figure or table of the paper
// (internal/figures has one file per figure) and then draws it with
// analysis/paper_figs.py.
func cmdFigure(args []string) {
	fs := flag.NewFlagSet("figure", flag.ExitOnError)
	root := fs.String("root", "", "opera-evaluation directory with campaign/ and analysis/ (default: . or ..)")
	keys := fs.String("key-cache", "", "directory of cached seller keys")
	plots := fs.String("plot-dir", "", "where the figure is written (default <root>/figures-out)")
	results := fs.String("results", "", "results directory (default <root>/campaign/out; <root>/figures-out/quick-results for a quick check)")
	py := fs.String("python", "python3", "python interpreter for the plotting code")
	dry := fs.Bool("dry-run", false, "print the commands without running them")
	plotOnly := fs.Bool("plot-only", false, "draw from the existing results without running experiments")
	bits := fs.Int("bits", 0, "quick check: override the modulus size of every step")
	scale := fs.Float64("scale", 0, "quick check: multiply the auctions of every matrix step")
	maxA := fs.Int("max-auctions", 0, "quick check: cap the auctions per restart")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `usage: opera-sim figure [flags] <name>|list

Runs the experiments that produce one figure or table of the evaluation
section and draws it. "list" prints every figure with its code and steps.
Names: scaling, params, micro, steps, ablation, party, network, concurrency,
attacks, robust, analytic, lengths, timing, chain, correct (or an output
file name such as fig_eval_network).

`)
		fs.PrintDefaults()
	}
	// accept the name before the flags too: opera-sim figure network --plot-only
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string(nil), args[1:]...), args[0])
	}
	fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	o := figures.Options{Root: *root, Results: *results, KeyCache: *keys, PlotDir: *plots, Python: *py, DryRun: *dry, PlotOnly: *plotOnly}
	if o.Root == "" {
		o.Root = ".."
		if _, err := os.Stat("campaign"); err == nil {
			o.Root = "."
		}
	}
	if o.PlotDir == "" {
		o.PlotDir = o.Root + "/figures-out"
	}
	if *bits > 0 {
		o.Extra = append(o.Extra, "--bits", strconv.Itoa(*bits))
	}
	if *scale > 0 {
		o.Extra = append(o.Extra, "--scale", strconv.FormatFloat(*scale, 'g', -1, 64))
	}
	if *maxA > 0 {
		o.Extra = append(o.Extra, "--max-auctions", strconv.Itoa(*maxA))
	}
	if o.Results == "" {
		o.Results = o.Root + "/campaign/out"
		if len(o.Extra) > 0 {
			// a quick check must not replace the campaign's results
			o.Results = o.PlotDir + "/quick-results"
		}
	}
	if fs.Arg(0) == "list" {
		for _, f := range figures.All() {
			fmt.Println(figures.Describe(f, o))
		}
		return
	}
	f, err := figures.Get(fs.Arg(0))
	if err != nil {
		fatal(err)
	}
	fmt.Print(figures.Describe(f, o))
	if err := figures.Run(f, o); err != nil {
		fatal(err)
	}
}
