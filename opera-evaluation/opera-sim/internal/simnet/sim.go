// Package simnet runs OPERA parties as goroutines on a virtual clock.
//
// Computation is real: every protocol step runs the actual cryptography
// and is timed with the thread CPU clock (CLOCK_THREAD_CPUTIME_ID) on a
// locked OS thread, which does not depend on how many parties share the
// host. Communication is modelled: a message sent at virtual time t
// arrives at t + serialisation + one-way delay (+ jitter, + retransmission
// delay on loss), in FIFO order per link, as over one TCP connection per
// pair. Each party is a machine with Cores cores: its computations (from
// all of its activities) are placed on a per-core calendar, and Runner.Do
// spreads independent tasks over the cores.
//
// Synchronisation is conservative (as in conservative parallel
// discrete-event simulation): a blocked receive is resolved, with a
// message arriving at t or with a timeout at its deadline t, only when no
// activity that could still send it a matching message can do so with an
// arrival before t. The bound is a lower bound on the next send time of
// every activity, propagated through the graph of blocked receivers and
// their possible senders, plus the minimum network delay as lookahead.
// Activities whose events are safe run in parallel on the host.
package simnet

import (
	"container/heap"
	"errors"
	"math"
	"math/rand"
	"runtime"
	"sort"
	"sync"
	"time"

	"operabench/operabench"

	"opera-sim/internal/metrics"
)

// PartyID identifies a party (buyer 0, auctioneer 1, comparator 2,
// sellers 3...).
type PartyID uint16

// Errors returned by Recv.
var (
	ErrTimeout  = errors.New("simnet: receive timeout")
	ErrStopped  = errors.New("simnet: simulation stopped")
	ErrDeadlock = errors.New("simnet: deadlock (all parties blocked without deadline)")
)

// Envelope is a message in flight or in a mailbox.
type Envelope struct {
	From, To PartyID
	Type     uint8
	Round    int
	Data     []byte
	Sent     time.Duration
	Arrive   time.Duration
	seq      uint64
}

// Filter selects messages.
type Filter func(e *Envelope) bool

// LinkSpec describes one direction of a link.
type LinkSpec struct {
	OneWay    time.Duration
	JitterPct float64 // standard deviation as a fraction of OneWay
	LossPct   float64 // per-segment loss probability in percent
	BWMbps    float64 // egress rate of the sending host (0 = unlimited)
}

// NetModel configures the emulated network.
type NetModel struct {
	Default LinkSpec
	// Override, if set, returns a per-pair spec (e.g. a region RTT matrix).
	Override func(from, to PartyID) (LinkSpec, bool)
	// MinOneWay, if set with Override, is the smallest one-way delay of
	// any link (the synchronisation lookahead).
	MinOneWay time.Duration
	MinRTO    time.Duration // retransmission timeout floor (Linux: 200 ms)
	Seed      int64
}

// lookahead returns a lower bound on the delay of every message.
func (n NetModel) lookahead() time.Duration {
	if n.Default.JitterPct > 0 {
		return 0 // jitter can shorten any delay (overrides copy the default spec)
	}
	if n.Override != nil {
		return n.MinOneWay
	}
	return n.Default.OneWay
}

// MSS and per-segment header bytes (Ethernet+IP+TCP+TLS record share).
const (
	MSS            = 1448
	SegmentHeaders = 66
)

// WireBytes returns the on-wire size of an application message.
func WireBytes(n int) int {
	seg := (n + 4 + MSS - 1) / MSS
	if seg < 1 {
		seg = 1
	}
	return n + 4 + seg*SegmentHeaders
}

// Sim is one simulation (normally one auction, or one batch of
// concurrent auctions).
type Sim struct {
	mu       sync.Mutex
	net      NetModel
	look     time.Duration
	rng      *rand.Rand
	parties  map[PartyID]*Party
	acts     []*Activity // live activities
	stopped  bool
	stopErr  error
	seq      uint64
	hostBusy map[PartyID]time.Duration
	linkLast map[[2]PartyID]time.Duration
	wg       sync.WaitGroup
	gate     chan struct{} // closed by Go: activities started before it wait
	opened   bool

	Sink     *metrics.Sink
	Labels   metrics.Labels
	TypeName func(uint8) string
	// Trace, if set, is called for every sent message (length audit).
	Trace func(e *Envelope)
	// Fixed, if set, replaces the measured duration of every named
	// computation step it lists by a fixed duration (the step still runs).
	// It removes run-to-run CPU variation, so that experiments on the
	// network measure the network alone.
	Fixed map[string]time.Duration
}

// New creates a simulation.
func New(net NetModel, sink *metrics.Sink, labels metrics.Labels) *Sim {
	if net.MinRTO == 0 {
		net.MinRTO = 200 * time.Millisecond
	}
	return &Sim{
		net: net, look: net.lookahead(), rng: rand.New(rand.NewSource(net.Seed)), parties: map[PartyID]*Party{},
		hostBusy: map[PartyID]time.Duration{}, linkLast: map[[2]PartyID]time.Duration{},
		Sink: sink, Labels: labels, gate: make(chan struct{}),
		TypeName: func(t uint8) string { return "type" + itoa(int(t)) },
	}
}

// Go releases the activities started so far. Until then they are
// registered but do not run, so that no activity can observe a state in
// which another initial activity does not exist yet (its absence would
// let the scheduler resolve a receive as a timeout too early). Wait calls
// Go; activities forked while the simulation runs start at once.
func (s *Sim) Go() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.opened {
		s.opened = true
		close(s.gate)
	}
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{digits[i%10]}, b...)
		i /= 10
	}
	return string(b)
}

// Party is a simulated machine.
type Party struct {
	sim      *Sim
	ID       PartyID
	Name     string
	Role     string
	Cores    int
	Slowdown float64 // >1 emulates slower hardware (T4 sellers)

	mailbox  []*Envelope // guarded by sim.mu
	cpuNs    int64       // guarded by sim.mu
	cpuLog   []cpuEntry  // guarded by sim.mu
	Traffic  *operabench.TypeCounters
	WireSent int64
	WireRecv int64

	m *Machine
}

// Machine is a host with a number of cores and a calendar of their busy
// intervals. Parties of different simulations can share one machine (a
// shared auctioneer serving concurrent auctions); its calendar then
// serialises their computations. Placement fills the earliest gap, so a
// request that arrives late in real time but early in virtual time is not
// delayed by later work.
type Machine struct {
	Cores int
	mu    sync.Mutex
	cal   [][]interval // per core: busy intervals, sorted and merged
}

// NewMachine returns a machine with the given number of cores.
func NewMachine(cores int) *Machine {
	if cores < 1 {
		cores = 1
	}
	return &Machine{Cores: cores}
}

// Busy returns the total busy time of the machine's cores.
func (m *Machine) Busy() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b time.Duration
	for _, iv := range m.cal {
		for _, x := range iv {
			b += x.e - x.s
		}
	}
	return b
}

type interval struct{ s, e time.Duration }

// place reserves d of one core at the earliest time >= at and returns the
// finish time. Requests may arrive out of virtual-time order (activities
// run concurrently), so a request fills the earliest gap that fits.
func (p *Party) place(at, d time.Duration) time.Duration { return p.m.place(at, d) }

func (m *Machine) place(at, d time.Duration) time.Duration {
	if d <= 0 {
		return at
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cal == nil {
		m.cal = make([][]interval, m.Cores)
	}
	bestCore, bestT, bestPos := -1, time.Duration(0), 0
	for c, iv := range m.cal {
		t := at
		pos := 0
		for pos < len(iv) && iv[pos].e <= t {
			pos++
		}
		for pos < len(iv) && iv[pos].s < t+d {
			if iv[pos].e > t {
				t = iv[pos].e
			}
			pos++
		}
		if bestCore < 0 || t < bestT {
			bestCore, bestT, bestPos = c, t, pos
		}
	}
	iv := m.cal[bestCore]
	n := interval{bestT, bestT + d}
	iv = append(iv, interval{})
	copy(iv[bestPos+1:], iv[bestPos:])
	iv[bestPos] = n
	if bestPos+1 < len(iv) && iv[bestPos+1].s <= n.e {
		iv[bestPos].e = maxDur(n.e, iv[bestPos+1].e)
		iv = append(iv[:bestPos+1], iv[bestPos+2:]...)
	}
	if bestPos > 0 && iv[bestPos-1].e >= iv[bestPos].s {
		iv[bestPos-1].e = maxDur(iv[bestPos-1].e, iv[bestPos].e)
		iv = append(iv[:bestPos], iv[bestPos+1:]...)
	}
	m.cal[bestCore] = iv
	return n.e
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

// reserve charges a computation that started at `start`: the sequential
// part on one core, then each parallel task group after the previous one,
// with the tasks of a group spread over the party's cores.
func (p *Party) reserve(start, seq time.Duration, groups [][]time.Duration) time.Duration {
	end := p.place(start, seq)
	for _, g := range groups {
		gEnd := end
		for _, d := range g {
			if f := p.place(end, d); f > gEnd {
				gEnd = f
			}
		}
		end = gEnd
	}
	return end
}

// AddParty registers a party on its own machine.
func (s *Sim) AddParty(id PartyID, name, role string, cores int, slowdown float64) *Party {
	return s.AddPartyOn(id, name, role, NewMachine(cores), slowdown)
}

// AddPartyOn registers a party on a (possibly shared) machine.
func (s *Sim) AddPartyOn(id PartyID, name, role string, m *Machine, slowdown float64) *Party {
	if slowdown <= 0 {
		slowdown = 1
	}
	p := &Party{sim: s, ID: id, Name: name, Role: role, Cores: m.Cores, Slowdown: slowdown, Traffic: &operabench.TypeCounters{}, m: m}
	s.mu.Lock()
	s.parties[id] = p
	s.mu.Unlock()
	return p
}

// Party returns a registered party.
func (s *Sim) Party(id PartyID) *Party {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parties[id]
}

type actState int

const (
	stRunning actState = iota
	stBlocked
	stJoining
	stDone
)

// Activity is an execution context of a party with its own virtual clock.
type Activity struct {
	P     *Party
	clock time.Duration // written under sim.mu (read freely by the owner)

	inDo      bool
	inCompute bool
	groups    [][]time.Duration // durations of the Do task groups of the running Compute
	taskCPU   time.Duration

	state actState  // guarded by sim.mu
	w     *waiter   // guarded by sim.mu (state == stBlocked)
	join  *joinWait // guarded by sim.mu
	lb    time.Duration
}

type joinWait struct {
	n      int
	ch     chan struct{}
	parent *Activity
}

// Start runs fn as a new activity of party p, starting at virtual time at.
func (s *Sim) Start(p *Party, at time.Duration, fn func(a *Activity)) *Activity {
	a := &Activity{P: p, clock: at}
	s.mu.Lock()
	s.acts = append(s.acts, a)
	s.mu.Unlock()
	s.wg.Add(1)
	gate := s.gate
	go func() {
		defer s.wg.Done()
		<-gate
		defer func() {
			s.mu.Lock()
			a.state = stDone
			if jw := a.join; jw != nil {
				if a.clock > jw.parent.clock {
					jw.parent.clock = a.clock
				}
				jw.n--
				if jw.n == 0 {
					jw.parent.state = stRunning
					close(jw.ch)
				}
			}
			s.removeDone()
			s.schedule()
			s.mu.Unlock()
		}()
		fn(a)
	}()
	return a
}

func (s *Sim) removeDone() {
	kept := s.acts[:0]
	for _, a := range s.acts {
		if a.state != stDone {
			kept = append(kept, a)
		}
	}
	for i := len(kept); i < len(s.acts); i++ {
		s.acts[i] = nil
	}
	s.acts = kept
}

// Fork starts a child activity of the same party at the current clock.
func (a *Activity) Fork(fn func(c *Activity)) *Activity {
	return a.P.sim.Start(a.P, a.clock, fn)
}

// Join waits until the child activities have finished and advances the
// clock to the latest of their clocks.
func (a *Activity) Join(cs ...*Activity) {
	s := a.P.sim
	s.mu.Lock()
	jw := &joinWait{ch: make(chan struct{}), parent: a}
	for _, c := range cs {
		if c.state != stDone {
			c.join = jw
			jw.n++
		} else if c.clock > a.clock {
			a.clock = c.clock
		}
	}
	if jw.n > 0 {
		a.state = stJoining
		s.schedule()
		s.mu.Unlock()
		<-jw.ch
		return
	}
	s.mu.Unlock()
}

// Wait releases the activities (Go) and blocks until every activity has
// finished.
func (s *Sim) Wait() {
	s.Go()
	s.wg.Wait()
}

// Stop ends the simulation: blocked and future receives return ErrStopped.
func (s *Sim) Stop(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked(err)
}

func (s *Sim) stopLocked(err error) {
	if s.stopped {
		return
	}
	s.stopped, s.stopErr = true, err
	for _, a := range s.acts {
		if a.state == stBlocked {
			w := a.w
			a.state, a.w = stRunning, nil
			w.stopped = true
			close(w.ch)
		}
	}
}

// Stopped reports whether Stop was called.
func (s *Sim) Stopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// Now returns the activity's virtual time.
func (a *Activity) Now() time.Duration { return a.clock }

// SetNow moves the clock forward (never backward).
func (a *Activity) SetNow(t time.Duration) {
	s := a.P.sim
	s.mu.Lock()
	if t > a.clock {
		a.clock = t
		s.schedule()
	}
	s.mu.Unlock()
}

// Sleep advances the virtual clock (deliberate delays, restarts).
func (a *Activity) Sleep(d time.Duration) {
	if d > 0 {
		a.SetNow(a.clock + d)
	}
}

// Sim returns the simulation.
func (a *Activity) Sim() *Sim { return a.P.sim }

// ---------------------------------------------------------------------
// Messaging.

type waiter struct {
	a        *Activity
	filter   Filter
	from     map[PartyID]bool // possible senders (nil: anyone)
	deadline time.Duration    // noDeadline = none
	ch       chan struct{}
	msg      *Envelope
	timedOut bool
	stopped  bool
}

const noDeadline = time.Duration(math.MaxInt64)

func (s *Sim) arrival(from, to PartyID, n int, t time.Duration) time.Duration {
	spec := s.net.Default
	if s.net.Override != nil {
		if o, ok := s.net.Override(from, to); ok {
			spec = o
		}
	}
	wire := WireBytes(n)
	start := t
	if b := s.hostBusy[from]; b > start {
		start = b
	}
	var ser time.Duration
	if spec.BWMbps > 0 {
		ser = time.Duration(float64(wire*8) / (spec.BWMbps * 1e6) * 1e9)
	}
	s.hostBusy[from] = start + ser
	lat := spec.OneWay
	if spec.JitterPct > 0 && lat > 0 {
		j := s.rng.NormFloat64() * spec.JitterPct / 100 * float64(lat)
		lat = time.Duration(math.Max(0, float64(lat)+j))
	}
	var lossDelay time.Duration
	if spec.LossPct > 0 {
		segs := (wire + MSS - 1) / MSS
		rto := s.net.MinRTO
		if r := 3 * spec.OneWay * 2; r > rto { // RTO ≈ max(200 ms, srtt + 4 rttvar)
			rto = r
		}
		for i := 0; i < segs; i++ {
			back := rto
			for s.rng.Float64() < spec.LossPct/100 {
				lossDelay += back
				back *= 2
			}
		}
	}
	arr := start + ser + lat + lossDelay
	k := [2]PartyID{from, to}
	if last := s.linkLast[k]; arr < last {
		arr = last
	}
	s.linkLast[k] = arr
	return arr
}

// Send transmits data to party `to`. It never blocks.
func (a *Activity) Send(to PartyID, typ uint8, round int, data []byte) {
	s := a.P.sim
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	dst := s.parties[to]
	if dst == nil {
		return
	}
	s.seq++
	e := &Envelope{From: a.P.ID, To: to, Type: typ, Round: round, Data: data, Sent: a.clock, seq: s.seq}
	e.Arrive = s.arrival(a.P.ID, to, len(data), a.clock)
	name := s.TypeName(typ)
	a.P.Traffic.For(name).AddMessage(true, len(data))
	a.P.WireSent += int64(WireBytes(len(data)))
	dst.mailbox = append(dst.mailbox, e)
	if s.Trace != nil {
		s.Trace(e)
	}
	s.schedule()
}

// peek returns the index of the matching envelope with the earliest
// arrival (-1 if none).
func (p *Party) peek(f Filter) int {
	best := -1
	for i, e := range p.mailbox {
		if f(e) && (best < 0 || e.Arrive < p.mailbox[best].Arrive || (e.Arrive == p.mailbox[best].Arrive && e.seq < p.mailbox[best].seq)) {
			best = i
		}
	}
	return best
}

// next returns the time of the waiter's next event and the index of the
// message (-1: the deadline).
func (w *waiter) next() (time.Duration, int) {
	i := w.a.P.peek(w.filter)
	if i >= 0 && w.a.P.mailbox[i].Arrive <= w.deadline {
		return w.a.P.mailbox[i].Arrive, i
	}
	return w.deadline, -1
}

// Recv waits for a matching message. timeout <= 0 waits forever. On
// timeout the clock advances to the deadline. from lists the parties that
// can send a matching message (none: any party); it only narrows the
// synchronisation and never changes the result.
func (a *Activity) Recv(f Filter, timeout time.Duration, from ...PartyID) (*Envelope, error) {
	s := a.P.sim
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil, ErrStopped
	}
	deadline := noDeadline
	if timeout > 0 {
		deadline = a.clock + timeout
	}
	w := &waiter{a: a, filter: f, deadline: deadline, ch: make(chan struct{})}
	if len(from) > 0 {
		w.from = map[PartyID]bool{}
		for _, p := range from {
			w.from[p] = true
		}
	}
	a.state, a.w = stBlocked, w
	s.schedule()
	s.mu.Unlock()
	<-w.ch
	switch {
	case w.stopped:
		return nil, ErrStopped
	case w.timedOut:
		return nil, ErrTimeout
	}
	return w.msg, nil
}

// Pending returns the number of messages waiting in the party's mailbox
// that match f (without removing them).
func (a *Activity) Pending(f Filter) int {
	s := a.P.sim
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range a.P.mailbox {
		if f(e) {
			n++
		}
	}
	return n
}

// lbHeap orders activities by their lower bound.
type lbHeap []*Activity

func (h lbHeap) Len() int            { return len(h) }
func (h lbHeap) Less(i, j int) bool  { return h[i].lb < h[j].lb }
func (h lbHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *lbHeap) Push(x interface{}) { *h = append(*h, x.(*Activity)) }
func (h *lbHeap) Pop() interface{} {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func addLook(t, l time.Duration) time.Duration {
	if t >= noDeadline-l {
		return noDeadline
	}
	return t + l
}

// computeLB sets a.lb, a lower bound on the time of the next send of every
// live activity: running activities send no earlier than their clock; a
// blocked activity acts at its next event or when woken by a message from
// one of its possible senders.
func (s *Sim) computeLB() {
	h := make(lbHeap, 0, len(s.acts))
	for _, a := range s.acts {
		switch a.state {
		case stRunning:
			a.lb = a.clock
		case stBlocked:
			a.lb, _ = a.w.next()
		default:
			a.lb = noDeadline
		}
		h = append(h, a)
	}
	heap.Init(&h)
	done := make(map[*Activity]bool, len(s.acts))
	for h.Len() > 0 {
		z := heap.Pop(&h).(*Activity)
		if done[z] {
			continue
		}
		done[z] = true
		if z.lb == noDeadline {
			break
		}
		v := addLook(z.lb, s.look)
		for _, y := range s.acts {
			if y == z || done[y] || y.state != stBlocked || v >= y.lb {
				continue
			}
			if y.w.from != nil && !y.w.from[z.P.ID] {
				continue
			}
			y.lb = v
			heap.Push(&h, y)
		}
	}
}

// bound is the earliest arrival of a message to w from its possible
// senders (other than w's own activity).
func (s *Sim) bound(w *waiter) time.Duration {
	b := noDeadline
	for _, z := range s.acts {
		if z == w.a || (w.from != nil && !w.from[z.P.ID]) {
			continue
		}
		if v := addLook(z.lb, s.look); v < b {
			b = v
		}
	}
	return b
}

// schedule resolves every blocked receive whose next event is safe.
// Called with s.mu held after any change of state.
func (s *Sim) schedule() {
	if s.stopped {
		return
	}
	for {
		s.computeLB()
		progressed := false
		running := false
		for _, a := range s.acts {
			switch a.state {
			case stRunning:
				running = true
				continue
			case stBlocked:
			default:
				continue
			}
			w := a.w
			t, idx := w.next()
			if t == noDeadline || t > s.bound(w) {
				continue
			}
			a.state, a.w = stRunning, nil
			if idx >= 0 {
				e := a.P.mailbox[idx]
				a.P.mailbox = append(a.P.mailbox[:idx], a.P.mailbox[idx+1:]...)
				if e.Arrive > a.clock {
					a.clock = e.Arrive
				}
				a.P.Traffic.For(s.TypeName(e.Type)).AddMessage(false, len(e.Data))
				a.P.WireRecv += int64(WireBytes(len(e.Data)))
				w.msg = e
			} else {
				a.clock = w.deadline
				w.timedOut = true
			}
			close(w.ch)
			progressed = true
			break // the mailbox and the bounds changed: recompute
		}
		if progressed {
			continue
		}
		if !running && s.anyBlocked() {
			s.stopLocked(ErrDeadlock)
		}
		return
	}
}

func (s *Sim) anyBlocked() bool {
	for _, a := range s.acts {
		if a.state == stBlocked {
			return true
		}
	}
	return false
}

// Err returns the reason the simulation stopped, if any.
func (s *Sim) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopErr
}

// ---------------------------------------------------------------------
// Computation.

// physSem bounds the number of tasks that run physically at once.
var physSem = make(chan struct{}, runtime.NumCPU())

// Compute runs fn, charges its measured duration to the activity's clock
// and records a span row. It returns the virtual duration.
func (a *Activity) Compute(name string, round int, fn func()) time.Duration {
	p := a.P
	start := a.clock
	a.groups, a.taskCPU = nil, 0
	a.inCompute = true
	physSem <- struct{}{}
	var perr interface{}
	cpu := measure(func() {
		defer func() { perr = recover() }()
		fn()
	})
	<-physSem
	s := p.sim
	var end time.Duration
	total := cpu + a.taskCPU
	if f, ok := s.Fixed[name]; ok && name != "" {
		end = p.reserve(start, f, nil)
		total = f
	} else {
		end = p.reserve(start, time.Duration(float64(cpu)*p.Slowdown), a.groups)
	}
	d := end - start
	a.groups, a.taskCPU = nil, 0
	a.inCompute = false
	s.mu.Lock()
	a.clock = end
	p.cpuNs += int64(total)
	p.cpuLog = append(p.cpuLog, cpuEntry{start: start, cpu: total})
	s.schedule()
	s.mu.Unlock()
	if name != "" {
		s.Sink.Write(metrics.Row{Labels: s.Labels, Party: p.Name, Role: p.Role, Kind: "span", Name: name,
			Round: round, TStart: int64(start), Wall: int64(d), CPUUser: int64(total)})
	}
	if perr != nil {
		panic(perr) // re-raised after the time was charged (aborts detected mid-step)
	}
	return d
}

// Do implements zk.Runner. Inside a Compute, tasks run physically in
// parallel and the activity is charged the makespan of their measured
// durations on the party's cores. Nested calls run inline.
func (a *Activity) Do(n int, f func(i int)) {
	if n <= 0 {
		return
	}
	if a.inDo || n == 1 || !a.inCompute {
		for i := 0; i < n; i++ {
			f(i)
		}
		return
	}
	a.inDo = true
	durs := make([]time.Duration, n)
	var wg sync.WaitGroup
	// The calling goroutine holds a physSem slot inside Compute; release
	// it while waiting so the tasks can use it.
	<-physSem
	var pmu sync.Mutex
	var perr interface{}
	for i := 0; i < n; i++ {
		wg.Add(1)
		physSem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-physSem }()
			durs[i] = measure(func() {
				defer func() {
					if r := recover(); r != nil {
						pmu.Lock()
						if perr == nil {
							perr = r
						}
						pmu.Unlock()
					}
				}()
				f(i)
			})
		}(i)
	}
	wg.Wait()
	physSem <- struct{}{}
	a.inDo = false
	if perr != nil {
		panic(perr)
	}
	var sum time.Duration
	for i := range durs {
		durs[i] = time.Duration(float64(durs[i]) * a.P.Slowdown)
		sum += durs[i]
	}
	a.groups = append(a.groups, durs)
	a.taskCPU += sum
}

// Makespan list-schedules tasks (in order) on c identical cores.
func Makespan(d []time.Duration, c int) time.Duration {
	if c < 1 {
		c = 1
	}
	if c == 1 {
		var s time.Duration
		for _, x := range d {
			s += x
		}
		return s
	}
	free := make([]time.Duration, c)
	var mk time.Duration
	for _, x := range d {
		k := 0
		for j := 1; j < c; j++ {
			if free[j] < free[k] {
				k = j
			}
		}
		free[k] += x
		if free[k] > mk {
			mk = free[k]
		}
	}
	return mk
}

// ---------------------------------------------------------------------
// Metrics helpers.

// Span records a span that may include waiting; it returns the end
// function. CPU is the party's measured CPU during the span.
func (a *Activity) Span(name string, round int) func() {
	s := a.P.sim
	start := a.clock
	s.mu.Lock()
	cpu0 := a.P.cpuNs
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		cpu := a.P.cpuNs - cpu0
		s.mu.Unlock()
		s.Sink.Write(metrics.Row{Labels: s.Labels, Party: a.P.Name, Role: a.P.Role, Kind: "span", Name: name,
			Round: round, TStart: int64(start), Wall: int64(a.clock - start), CPUUser: cpu})
	}
}

// Value records a scalar.
func (a *Activity) Value(name string, round int, v float64, note string) {
	s := a.P.sim
	s.Sink.Write(metrics.Row{Labels: s.Labels, Party: a.P.Name, Role: a.P.Role, Kind: "value", Name: name,
		Round: round, TStart: int64(a.clock), Value: v, HasValue: true, Note: note})
}

type cpuEntry struct {
	start time.Duration
	cpu   time.Duration
}

// CPUBefore returns the CPU time of computations that started before t
// (honest work wasted before a rejection at virtual time t).
func (p *Party) CPUBefore(t time.Duration) time.Duration {
	p.sim.mu.Lock()
	defer p.sim.mu.Unlock()
	var sum time.Duration
	for _, e := range p.cpuLog {
		if e.start < t {
			sum += e.cpu
		}
	}
	return sum
}

// CPU returns the party's measured CPU time so far.
func (p *Party) CPU() time.Duration {
	p.sim.mu.Lock()
	defer p.sim.mu.Unlock()
	return time.Duration(p.cpuNs)
}

// WriteTraffic writes one traffic row per message type and a total row.
func (s *Sim) WriteTraffic() {
	s.mu.Lock()
	ps := make([]*Party, 0, len(s.parties))
	for _, p := range s.parties {
		ps = append(ps, p)
	}
	s.mu.Unlock()
	sort.Slice(ps, func(i, j int) bool { return ps[i].ID < ps[j].ID })
	for _, p := range ps {
		var tot operabench.Snapshot
		for _, name := range p.Traffic.Names() {
			sn := p.Traffic.For(name).Snapshot()
			tot.BytesSent += sn.BytesSent
			tot.BytesRecv += sn.BytesRecv
			tot.MsgsSent += sn.MsgsSent
			tot.MsgsRecv += sn.MsgsRecv
			s.Sink.Write(metrics.Row{Labels: s.Labels, Party: p.Name, Role: p.Role, Kind: "traffic", Name: "msg." + name,
				BytesSent: sn.BytesSent, BytesRecv: sn.BytesRecv, MsgsSent: sn.MsgsSent, MsgsRecv: sn.MsgsRecv})
		}
		s.Sink.Write(metrics.Row{Labels: s.Labels, Party: p.Name, Role: p.Role, Kind: "traffic", Name: "msg.total",
			BytesSent: tot.BytesSent, BytesRecv: tot.BytesRecv, MsgsSent: tot.MsgsSent, MsgsRecv: tot.MsgsRecv,
			Value: float64(p.WireSent), HasValue: true, Note: "value=wire bytes sent"})
		s.Sink.Write(metrics.Row{Labels: s.Labels, Party: p.Name, Role: p.Role, Kind: "cpu", Name: "party.cpu",
			CPUUser: int64(p.CPU())})
	}
}

// Parties returns all parties sorted by ID.
func (s *Sim) Parties() []*Party {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := make([]*Party, 0, len(s.parties))
	for _, p := range s.parties {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].ID < ps[j].ID })
	return ps
}
