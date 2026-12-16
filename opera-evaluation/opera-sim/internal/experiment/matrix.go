// Package experiment maps the rows of experiment_matrix.csv to simulator
// runs and implements the experiment-specific procedures (correctness,
// micro-benchmarks, concurrency, violations, leakage audits). Every run
// writes rows in the operabench schema to <out>/logs/<config_id>.csv and
// one summary line per configuration to <out>/summary.csv.
package experiment

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"opera-sim/internal/bgn"
	"opera-sim/internal/protocol"
	"opera-sim/internal/simnet"
)

// Row is one row of experiment_matrix.csv.
type Row map[string]string

// LoadMatrix reads the experiment matrix.
func LoadMatrix(path string) ([]Row, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(recs) < 1 {
		return nil, fmt.Errorf("%s: empty", path)
	}
	var rows []Row
	for _, r := range recs[1:] {
		row := Row{}
		for i, h := range recs[0] {
			if i < len(r) {
				row[h] = strings.TrimSpace(r[i])
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (r Row) int(k string, def int) int {
	if v, err := strconv.Atoi(r[k]); err == nil {
		return v
	}
	return def
}

func (r Row) float(k string, def float64) float64 {
	if v, err := strconv.ParseFloat(r[k], 64); err == nil {
		return v
	}
	return def
}

// Options are the command-line settings shared by all experiments.
type Options struct {
	OutDir      string
	Scale       float64 // multiplies auctions per restart (>0)
	MaxAuctions int     // caps auctions per restart (0 = none)
	MaxRestarts int     // caps restarts (0 = none)
	Bits        int     // overrides the modulus size (0 = matrix value)
	KeyCache    string  // directory of cached keys ("" = fresh keys per restart)
	ArmSlowdown float64 // measured arm64/x86 CPU-time ratio for T4 rows (0 = skip them)
	RegionRTT   string  // JSON file with a region RTT matrix in ms (T3 rows)
	Timeout     time.Duration
	Seed        int64
	Member      bgn.Membership
	ConstBSGS   bool
	Workers     int
	Verbose     bool
	CostModel   string // E10.1: JSON cost model (empty: calibrate by simulated auctions)
	CostTable   string // JSON {step name: seconds}: fixed step durations (network experiments)
	TopologyDir string // E10.1: directory with zoo-A.gml, zoo-B.gml (Topology Zoo)
	Calibrate   int    // E10.1: auctions per calibration point (default 2)
}

// Plan is a matrix row resolved into a runnable experiment.
type Plan struct {
	Row        Row
	ID, Exp    string
	Kind       string // auction, metamorphic, edge, micro, keys, amortise, concurrent, shared-sellers, frr, abort, lengths, timing, timing-micro, distinguisher, chain
	Skip       string // reason when the row is not run by the simulator
	Cfg        *protocol.Config
	Auctions   int
	Restarts   int
	Concurrent int
	Relation   string // E1.3: M1..M5
	Profile    string // E8.2: loss1, jitter10, skew2s, restart, arm-seller
	PerSetup   int    // E7.3: auctions per setup
}

var (
	reRelation = regexp.MustCompile(`metamorphic (M[1-5])`)
	reProfile  = regexp.MustCompile(`benign profile ([a-z0-9-]+)`)
	rePerSetup = regexp.MustCompile(`auctions per setup = ([0-9]+)`)
)

var costTables = map[string]map[string]time.Duration{}

// costTable loads a JSON object {step name: seconds} (cached by path).
func costTable(path string) map[string]time.Duration {
	if path == "" {
		return nil
	}
	if t, ok := costTables[path]; ok {
		return t
	}
	b, err := os.ReadFile(path)
	if err != nil {
		panic(fmt.Sprintf("cost table: %v", err))
	}
	var m map[string]float64
	if err := json.Unmarshal(b, &m); err != nil {
		panic(fmt.Sprintf("cost table %s: %v", path, err))
	}
	t := map[string]time.Duration{}
	for k, v := range m {
		t[k] = time.Duration(v * float64(time.Second))
	}
	costTables[path] = t
	return t
}

// PlanRow maps a matrix row to a plan.
func PlanRow(r Row, o Options) Plan {
	p := Plan{Row: r, ID: r["config_id"], Exp: r["exp"], Kind: "auction"}
	ver := r["version"]
	switch {
	case ver == "analytic":
		p.Skip = "analytic: run analysis/opera_analytic.py"
		return p
	case ver == "fuzz":
		p.Skip = "fuzzing: run `go test -run=^$ -fuzz=FuzzOpen ./internal/protocol/`, one target at a time (see README)"
		return p
	case ver == "PPAS-TTP", strings.HasPrefix(ver, "MP-SPDZ"), ver == "2PC-ABY", ver == "ThFHE-Lattigo":
		p.Skip = "external baseline " + ver + ": out of scope of this simulator"
		return p
	case ver == "V2-P":
		p.Skip = "V2-P (prime-order backend) is not implemented"
		return p
	case ver == "sim":
		p.Kind = "chain"
		ver = "V2-" + r["w"] // the OPERA version whose cost model drives decisions
		if r["w"] == "" {
			ver = "V2-32"
		}
	case ver == "micro":
		switch p.Exp {
		case "E7.2":
			p.Kind = "keys"
		case "E7.3":
			p.Kind = "amortise"
		default:
			p.Kind = "micro"
		}
		ver = "V2-32"
	case ver == "round-micro":
		p.Kind = "timing-micro"
		ver = "V2-32"
	}
	cfg := protocol.Defaults()
	v, err := protocol.ParseVersion(ver)
	if err != nil {
		p.Skip = err.Error()
		return p
	}
	cfg.ID = p.ID
	cfg.Version = v
	cfg.Tournament = r["tournament"]
	cfg.K = r.int("k", cfg.K)
	cfg.D = r.int("d", cfg.D)
	cfg.W = r.int("w", cfg.W)
	cfg.Bits = r.int("modulus_bits", cfg.Bits)
	if o.Bits > 0 {
		cfg.Bits = o.Bits
	}
	cfg.Br = int64(r.int("B_r", int(cfg.Br)))
	cfg.Amax = int64(r.int("A_max", int(cfg.Amax)))
	cfg.Emax = cfg.Amax
	cfg.Workload = r["workload"]
	if cfg.Workload == "" {
		cfg.Workload = "uniform"
	}
	cfg.Cores = r.int("cores", cfg.Cores)
	rtt := r.float("rtt_ms", 0.3)
	cfg.Net = simnet.NetModel{Default: simnet.LinkSpec{
		OneWay:    time.Duration(rtt / 2 * float64(time.Millisecond)),
		JitterPct: r.float("jitter_pct", 0),
		LossPct:   r.float("loss_pct", 0),
		BWMbps:    r.float("bw_mbps", 10000),
	}}
	cfg.Member = o.Member
	cfg.ConstTimeBSGS = o.ConstBSGS
	cfg.FixedCost = costTable(o.CostTable)
	if o.Timeout > 0 {
		cfg.Timeout = o.Timeout
	}
	cfg.Seed = o.Seed + int64(hash(p.ID))
	cfg.Fault = r["violation"]
	if f := r.float("f_malicious_pct", 0); f > 0 {
		cfg.Fault, cfg.FaultFrac = "abort", f/100
	}
	if r["seller_hw"] == "arm64" {
		if o.ArmSlowdown <= 0 {
			p.Skip = "arm64 sellers: pass --arm-slowdown <measured CPU-time ratio> (run `opera-sim micro` on the device)"
			return p
		}
		cfg.SellerSlowdown = o.ArmSlowdown
	}
	if r["testbed"] == "T3" {
		if err := regionNet(&cfg, o.RegionRTT); err != nil {
			p.Skip = err.Error()
			return p
		}
	}
	notes := r["notes"]
	if m := reRelation.FindStringSubmatch(notes); m != nil {
		p.Kind, p.Relation = "metamorphic", m[1]
	}
	if m := reProfile.FindStringSubmatch(notes); m != nil {
		p.Kind, p.Profile = "frr", m[1]
		applyProfile(&cfg, p.Profile, o)
		if p.Profile == "arm-seller" && o.ArmSlowdown <= 0 {
			p.Skip = "arm-seller profile: pass --arm-slowdown"
			return p
		}
	}
	if m := rePerSetup.FindStringSubmatch(notes); m != nil {
		p.PerSetup, _ = strconv.Atoi(m[1])
	}
	switch p.Exp {
	case "E1.4":
		p.Kind = "edge"
	case "E6.1":
		p.Kind = "concurrent"
	case "E6.3":
		p.Kind = "shared-sellers"
	case "E8.4":
		p.Kind = "abort"
		if cfg.Fault == "" {
			cfg.Fault = "abort" // 0% row: same rerun bookkeeping
		}
	case "E9.2":
		p.Kind = "lengths"
	case "E9.3":
		if p.Kind != "timing-micro" {
			p.Kind = "timing"
		}
		cfg.LogSecrets = true
	case "E9.4":
		p.Kind = "distinguisher"
		cfg.LogSecrets = true
	case "E6.5":
		p.Skip = "energy (RAPL) is not measurable in the simulator; E2.1 rows give the CPU time"
		return p
	}
	p.Concurrent = r.int("concurrent", 1)
	p.Auctions = scale(r.int("auctions_per_restart", 1), o)
	p.Restarts = r.int("restarts", 1)
	if o.MaxRestarts > 0 && p.Restarts > o.MaxRestarts {
		p.Restarts = o.MaxRestarts
	}
	if p.Kind != "chain" && p.Kind != "edge" {
		if err := cfg.Validate(); err != nil {
			p.Skip = err.Error()
			return p
		}
	}
	p.Cfg = &cfg
	return p
}

func scale(n int, o Options) int {
	if o.Scale > 0 {
		n = int(math.Ceil(float64(n) * o.Scale))
	}
	if o.MaxAuctions > 0 && n > o.MaxAuctions {
		n = o.MaxAuctions
	}
	if n < 1 {
		n = 1
	}
	return n
}

func hash(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

// applyProfile sets the benign fault profile of E8.2.
func applyProfile(cfg *protocol.Config, prof string, o Options) {
	switch prof {
	case "loss1":
		cfg.Net.Default.LossPct = 1
	case "jitter10":
		cfg.Net.Default.JitterPct = 10
	case "skew2s":
		cfg.SkewMax = 2 * time.Second
	case "restart":
		cfg.RestartProb, cfg.RestartDelay = 0.05, 2*time.Second
	case "arm-seller":
		cfg.SellerSlowdown = o.ArmSlowdown
	}
}

// DefaultRegions is a nominal five-region RTT matrix (ms) used for T3
// rows when no measured matrix is given: us-east, us-west, eu-west,
// ap-south, ap-northeast. Replace it with measured values (--region-rtt).
var DefaultRegions = [][]float64{
	{1, 62, 75, 190, 150},
	{62, 1, 135, 225, 105},
	{75, 135, 1, 120, 215},
	{190, 225, 120, 1, 110},
	{150, 105, 215, 110, 1},
}

// regionNet places parties round-robin in regions (auctioneer and
// comparator in region 0, the buyer in region 1).
func regionNet(cfg *protocol.Config, path string) error {
	m := DefaultRegions
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
	}
	n := len(m)
	region := func(id simnet.PartyID) int {
		switch id {
		case protocol.IDAuctioneer, protocol.IDComparator:
			return 0
		case protocol.IDBuyer:
			return 1 % n
		}
		return protocol.SellerIndex(id) % n
	}
	base := cfg.Net.Default
	minOW := time.Duration(math.MaxInt64)
	for i := range m {
		for j := range m[i] {
			if ow := time.Duration(m[i][j] / 2 * float64(time.Millisecond)); ow < minOW {
				minOW = ow
			}
		}
	}
	cfg.Net.MinOneWay = minOW
	cfg.Net.Override = func(from, to simnet.PartyID) (simnet.LinkSpec, bool) {
		s := base
		s.OneWay = time.Duration(m[region(from)][region(to)] / 2 * float64(time.Millisecond))
		return s, true
	}
	return nil
}
