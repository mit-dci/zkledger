package protocol

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"sync"
	"time"

	"opera-sim/internal/metrics"
	"opera-sim/internal/simnet"
	"opera-sim/internal/workload"
)

// RunOptions controls one auction run.
type RunOptions struct {
	Sink   *metrics.Sink
	Labels metrics.Labels // Auction is set by RunAuction
	Trace  func(e *simnet.Envelope)
	Policy *Policy    // fixed policy (nil: drawn from the configuration)
	X      [][]int64  // fixed seller inputs (nil: drawn from the workload)
	Rng    *rand.Rand // nil: derived from cfg.Seed and the auction index

	// Machines places parties on shared machines (concurrent auctions
	// sharing an auctioneer or sellers); nil entries get their own.
	Machines map[simnet.PartyID]*simnet.Machine
	// Exclude lists sellers that are not invited (reruns after an abort).
	Exclude map[int]bool
	// Fault overrides the injected fault (fixed corrupted set over reruns).
	Fault *Fault
}

// lockedSource makes a math/rand source safe for the concurrent actors.
type lockedSource struct {
	mu  sync.Mutex
	src rand.Source64
}

func (s *lockedSource) Int63() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.src.Int63()
}

func (s *lockedSource) Uint64() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.src.Uint64()
}

func (s *lockedSource) Seed(seed int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.src.Seed(seed)
}

// NewRand returns a goroutine-safe generator.
func NewRand(seed int64) *rand.Rand {
	return rand.New(&lockedSource{src: rand.NewSource(seed).(rand.Source64)})
}

// AuctionSeed derives the seed of one auction.
func AuctionSeed(cfg *Config, restart, auction int) int64 {
	return cfg.Seed*1_000_003 + int64(restart)*10_007 + int64(auction)
}

// BuildPolicy draws the policy and the seller inputs of an auction. The
// inputs always satisfy the honest policy (S <= B_r); for A04 the
// declared attribute bounds are enlarged so that in-range attributes can
// exceed the score bound.
func BuildPolicy(cfg *Config, rng *rand.Rand) (*Policy, [][]int64, error) {
	var wp *workload.Policy
	var err error
	if cfg.Workload == "random-policy" {
		wp = workload.RandomPolicy(rng, cfg.Br)
	} else if wp, err = workload.MakePolicy(rng, cfg.D, cfg.Br, 10, 1); err != nil {
		return nil, nil, err
	}
	gen, err := workload.NewGenerator(cfg.Workload, wp, rng, cfg.TraceCSV)
	if err != nil {
		return nil, nil, err
	}
	X := gen.Sellers(cfg.K)
	M := append([]int64(nil), wp.M...)
	if cfg.Fault == "A04" {
		sum := int64(0)
		for _, w := range wp.W {
			sum += w
		}
		for j := range M {
			M[j] = int64(math.Ceil(float64(cfg.Br) * 1.5 / float64(sum)))
		}
	}
	pol := &Policy{D: len(wp.W), W: wp.W, M: M, Dir: wp.Dir, Br: cfg.Br, Amax: cfg.Amax, Emax: cfg.Emax,
		Width: cfg.Width(), Version: cfg.Version.Name, K: cfg.K}
	return pol, X, nil
}

// Fault classes by the party that runs them.
var (
	SetupFaults      = []string{"A01", "A02"}
	SellerFaults     = []string{"A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10", "A11", "A17", "A18", "A19", "A20", "A24", "A26", "A27", "A28", "A29", "A30"}
	AuctioneerFaults = []string{"A13", "A14", "A15", "A16", "A21", "A22", "A23", "A25"}
	ComparatorFaults = []string{"A12"}
)

func in(s string, set []string) bool {
	for _, x := range set {
		if x == s {
			return true
		}
	}
	return false
}

// AllFaults lists A01..A30.
func AllFaults() []string {
	var out []string
	for i := 1; i <= 30; i++ {
		out = append(out, fmt.Sprintf("A%02d", i))
	}
	return out
}

// FaultApplies reports whether a violation class can be injected in a
// version (e.g. token attacks need V2 tokens and proofs).
func FaultApplies(c string, v Version) bool {
	switch c {
	case "A07", "A08", "A09", "A10", "A19", "A20":
		return v.Family == FamV2
	case "A11":
		return v.Family == FamV3 || (v.Family == FamV2 && !v.NoIn)
	case "A05", "A06", "A18", "A01", "A02":
		return v.Family != FamV0
	case "A12", "A14":
		return v.Family != FamV0
	case "A15", "A16":
		return v.Family != FamV0
	}
	return c == "abort" || in(c, SellerFaults) || in(c, AuctioneerFaults) || in(c, ComparatorFaults)
}

// SetupCorruption returns the seller corrupted at registration (A01/A02).
func SetupCorruption(cfg *Config, restart int) map[int]string {
	if !in(cfg.Fault, SetupFaults) {
		return nil
	}
	rng := rand.New(rand.NewSource(AuctionSeed(cfg, restart, -1)))
	return map[int]string{rng.Intn(cfg.K): cfg.Fault}
}

func newFault(cfg *Config, st *Setup, invited []int, rng *rand.Rand) *Fault {
	c := cfg.Fault
	if c == "" {
		return nil
	}
	f := &Fault{ID: c, Attacker: math.MaxUint16, Colluder: math.MaxUint16}
	pick := func() int { return invited[rng.Intn(len(invited))] }
	switch {
	case in(c, SetupFaults):
		for i, k := range st.Keys {
			if k.Corrupted == c {
				f.Attacker = SellerID(i)
			}
		}
	case in(c, SellerFaults):
		if len(invited) == 0 {
			return f
		}
		f.Attacker = SellerID(pick())
		switch c {
		case "A20":
			f.Variant = rng.Intn(3)
		case "A28":
			opts := []int{0, int(MsgCommit)}
			switch cfg.Version.Family {
			case FamV2:
				opts = append(opts, int(MsgToken), int(MsgCrossKey))
				if !cfg.Version.NoIn {
					opts = append(opts, int(MsgInProof))
				}
			case FamV3:
				opts = append(opts, int(MsgInProof))
			}
			f.Variant = opts[rng.Intn(len(opts))]
		}
	case in(c, AuctioneerFaults):
		f.Attacker = IDAuctioneer
		if len(invited) > 0 {
			f.Colluder = SellerID(pick())
		}
	case in(c, ComparatorFaults):
		f.Attacker = IDComparator
	case c == "abort": // E8.4: a fraction of sellers abort in their first round
		n := int(math.Round(cfg.FaultFrac * float64(len(invited))))
		perm := rng.Perm(len(invited))
		f.Aborters = map[int]bool{}
		for _, p := range perm[:n] {
			f.Aborters[invited[p]] = true
		}
	}
	return f
}

// SellerMsgs is the number of messages per seller that the comparison
// functionality waits for in sequence after the relay phase.
func (c *Config) SellerMsgs() int {
	switch {
	case c.Version.Family == FamV3, c.Version.Family == FamV2 && !c.Version.NoIn:
		return 4 // commit and input proof of both sides
	}
	return 2 // commits only
}

// ReceiptTimeout is the auctioneer's wait for a receipt. Timeouts are
// nested: a party that depends on a chain of participant timeouts waits
// for all of them, so a silent seller is blamed by the party that waits
// for it directly and not by the auctioneer (which would blame the
// comparison functionality).
func (c *Config) ReceiptTimeout() time.Duration {
	return time.Duration(c.SellerMsgs()+1) * c.Timeout
}

// RelayTimeout is the wait for a message relayed by the auctioneer. The
// auctioneer waits for the four round messages with one participant
// timeout each, so a receiver that outwaits that chain and still sees
// nothing can blame the auctioneer: an honest one would have aborted.
func (c *Config) RelayTimeout() time.Duration { return 5 * c.Timeout }

// Bound is the buyer's global deadline for one auction (it only catches
// an auctioneer that never answers).
func (c *Config) Bound() time.Duration {
	return c.OfferWindow + time.Duration(6*c.K+10)*c.Timeout
}

// RunAuction runs one auction on the given setup and returns its result.
func RunAuction(cfg *Config, st *Setup, restart, auction int, opt RunOptions) (*Result, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(st.Keys) < cfg.K {
		return nil, errors.New("setup has fewer keys than k")
	}
	rng := opt.Rng
	if rng == nil {
		rng = NewRand(AuctionSeed(cfg, restart, auction))
	}
	pol, X := opt.Policy, opt.X
	if pol == nil || X == nil {
		p, x, err := BuildPolicy(cfg, rng)
		if err != nil {
			return nil, err
		}
		if pol == nil {
			pol = p
		}
		if X == nil {
			X = x
		}
	}
	env := &Env{Cfg: cfg, Setup: st, Pol: pol, PolDigest: pol.Digest(), R: uint32(auction), X: X, Rng: rng,
		Res: &Result{Winner: -1, Expected: -1, Blame: -1, DetectedBy: -1}}
	rng.Read(env.Sid[:])
	env.bound = cfg.Bound()

	lab := opt.Labels
	lab.Restart, lab.Auction = restart, auction
	net := cfg.Net
	net.Seed = AuctionSeed(cfg, restart, auction)
	sim := simnet.New(net, opt.Sink, lab)
	sim.TypeName = TypeName
	sim.Trace = opt.Trace
	sim.Fixed = cfg.FixedCost
	env.Sim = sim

	add := func(id simnet.PartyID, role string, slow float64) *simnet.Party {
		if m := opt.Machines[id]; m != nil {
			return sim.AddPartyOn(id, PartyName(id), role, m, slow)
		}
		return sim.AddParty(id, PartyName(id), role, cfg.Cores, slow)
	}
	pb := add(IDBuyer, "buyer", 1)
	pa := add(IDAuctioneer, "auctioneer", 1)
	pc := add(IDComparator, "comparator", 1)
	sellers := make([]*simnet.Party, cfg.K)
	for i := 0; i < cfg.K; i++ {
		sellers[i] = add(SellerID(i), "seller", cfg.SellerSlowdown)
	}
	// Invitation: sellers whose key-validity proof was accepted.
	for i := 0; i < cfg.K; i++ {
		k := st.Keys[i]
		if opt.Exclude[i] {
			continue
		}
		if k.Valid {
			env.Invited = append(env.Invited, i)
			continue
		}
		env.flag(i, "registration: "+k.Reject, 0)
	}
	env.Fault = newFault(cfg, st, env.Invited, rng)
	if opt.Fault != nil {
		env.Fault = opt.Fault
	}
	env.Res.Fault = env.Fault
	if f := env.Fault; f != nil && in(f.ID, SetupFaults) && f.Attacker != math.MaxUint16 {
		env.markInjected(0, "corrupted key at registration ("+f.ID+")")
	}
	for i := 0; i < cfg.K; i++ {
		env.Res.Scores = append(env.Res.Scores, pol.Score(X[i]))
	}

	sim.Start(pb, 0, func(a *simnet.Activity) { runBuyer(env, a) })
	sim.Start(pa, 0, func(a *simnet.Activity) { runAuctioneer(env, a) })
	if cfg.Version.Family != FamV0 {
		sim.Start(pc, 0, func(a *simnet.Activity) { runComparator(env, a) })
	}
	for _, i := range env.Invited {
		i := i
		sim.Start(sellers[i], 0, func(a *simnet.Activity) { runSeller(env, a, i) })
	}
	sim.Wait()

	res := env.Res
	if err := sim.Err(); err != nil && res.Err == nil && !res.Completed && !res.Aborted {
		res.Err = err
	}
	// Ground truth over the admitted set (the tie rule is a total order,
	// so every schedule has the same winner).
	adm := append([]int(nil), res.Admitted...)
	sort.Ints(adm)
	for _, i := range adm {
		if res.Expected < 0 || res.Scores[i] > res.Scores[res.Expected] {
			res.Expected = i
		}
	}
	if res.Flagged != nil {
		for i := range res.Flagged {
			if f := env.Fault; f != nil && f.Attacker == SellerID(i) && !res.Injected {
				res.Injected = true
			}
		}
	}
	// CPU of honest parties, and the part spent before the violation was
	// detected (wasted work, E8.1).
	at := time.Duration(-1)
	if det, _, t, _ := res.Detection(env.Fault); det {
		at = t
	}
	for _, p := range sim.Parties() {
		if f := env.Fault; f != nil && (p.ID == f.Attacker || (f.Aborters != nil && f.Aborters[SellerIndex(p.ID)])) {
			continue
		}
		res.HonestCPU += p.CPU()
		if at >= 0 {
			res.Waste += p.CPUBefore(at)
		}
	}
	sim.WriteTraffic()
	writeSummary(opt.Sink, lab, cfg, env, res)
	return res, nil
}

// Correct reports whether the auction completed with the ground-truth winner.
func (r *Result) Correct() bool { return r.Completed && r.Winner == r.Expected }

// Detection summarises how a fault was handled: detected (abort or offer
// rejection), the blamed party and the detection time.
func (r *Result) Detection(f *Fault) (detected bool, blamed simnet.PartyID, at time.Duration, how string) {
	if f == nil {
		return false, math.MaxUint16, 0, ""
	}
	if r.Aborted {
		return true, simnet.PartyID(r.Blame), r.DetectAt, "abort"
	}
	if i := SellerIndex(f.Attacker); i >= 0 {
		if _, ok := r.Flagged[i]; ok {
			return true, f.Attacker, r.FlagAt[i], "rejected"
		}
	}
	return false, math.MaxUint16, 0, ""
}

func writeSummary(sink *metrics.Sink, lab metrics.Labels, cfg *Config, env *Env, r *Result) {
	if sink == nil {
		return
	}
	val := func(name string, v float64, note string) {
		sink.Write(metrics.Row{Labels: lab, Party: "auction", Role: "summary", Kind: "value", Name: name, Value: v, HasValue: true, Note: note})
	}
	b := func(x bool) float64 {
		if x {
			return 1
		}
		return 0
	}
	val("result.completed", b(r.Completed), "")
	val("result.correct", b(r.Correct()), fmt.Sprintf("winner=%d expected=%d", r.Winner, r.Expected))
	val("result.admitted", float64(len(r.Admitted)), "")
	val("result.rejected", float64(r.Rejected), "")
	val("result.max_wait_ns", float64(r.MaxWait), "")
	val("result.honest_cpu_ns", float64(r.HonestCPU), "")
	val("result.cert_bytes", float64(r.CertBytes), "")
	if r.Aborted {
		val("result.aborted", 1, fmt.Sprintf("phase=%s check=%s blame=%s by=%s", r.Phase, r.Check, PartyName(simnet.PartyID(r.Blame)), PartyName(simnet.PartyID(r.DetectedBy))))
		val("result.detect_ns", float64(r.DetectAt), "")
	} else {
		val("result.aborted", 0, "")
	}
	if f := env.Fault; f != nil {
		det, blamed, at, how := r.Detection(f)
		why := ""
		switch how {
		case "abort":
			why = fmt.Sprintf("phase=%s check=%s", r.Phase, r.Check)
		case "rejected":
			why = "check=" + r.Flagged[SellerIndex(f.Attacker)]
		}
		note := fmt.Sprintf("fault=%s attacker=%s injected=%v how=%s %s", f.ID, PartyName(f.Attacker), r.Injected, how, why)
		val("fault.injected", b(r.Injected), r.InjectNote)
		val("fault.detected", b(det), note)
		val("fault.attributed", b(det && blamed == f.Attacker), "blamed="+PartyName(blamed))
		if det && r.Injected {
			val("fault.ttr_ns", float64(at-r.InjectAt), "")
			val("fault.waste_ns", float64(r.Waste), "honest CPU before detection")
		}
		if r.InvalidSent > 0 {
			val("fault.invalid_sent", float64(r.InvalidSent), "")
			val("fault.attacker_cpu_ns", float64(r.AttackerCPU), "")
			val("fault.reject_cpu_ns", float64(r.RejectCPU), "")
		}
	}
	if r.Err != nil {
		val("result.error", 1, r.Err.Error())
	}
}
