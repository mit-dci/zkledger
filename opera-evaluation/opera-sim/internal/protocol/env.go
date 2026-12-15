package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"math/rand"
	"sync"
	"time"

	"opera-sim/internal/codec"
	"opera-sim/internal/simnet"
	"opera-sim/internal/zk"
)

// Result is the outcome of one auction run.
type Result struct {
	Completed bool
	Winner    int // seller index (-1 if none)
	Expected  int // ground truth with the same inputs and admitted set
	Scores    []int64

	Aborted    bool
	Phase      string
	Check      string
	Blame      int // party ID of the blamed party, -1 if none
	DetectedBy int
	DetectAt   time.Duration
	Injected   bool
	InjectAt   time.Duration
	InjectNote string

	Flagged     map[int]string // seller index -> reason (rejected or ignored offers)
	FlagAt      map[int]time.Duration
	Rejected    int // offers rejected by verification or rules
	InvalidSent int // invalid offers sent by an attacker (A29)
	AttackerCPU time.Duration
	RejectCPU   time.Duration // auctioneer CPU spent on rejected offers

	Admitted []int
	Sigma    []int
	Matches  []Match
	Gammas   []bool
	V        [][2]int64         // comparator inputs per round (LogSecrets only)
	S        [][2]int64         // scores of the two sides per round (LogSecrets only)
	Extract  [][2]time.Duration // extraction time of each side (LogSecrets only)
	Steps    [][2]int64         // BSGS giant steps of each side (LogSecrets only)

	Fault     *Fault        // the injected fault (nil if honest)
	Samples   []RoundSample // per seller and round (LogSecrets only)
	HonestCPU time.Duration // CPU of all honest parties
	Waste     time.Duration // CPU of honest parties spent before the detection

	Total     time.Duration
	Offers    time.Duration
	Rounds    time.Duration
	Verify    time.Duration
	Cert      time.Duration
	MaxWait   time.Duration // smallest participant timeout under which no wait would have timed out
	CertBytes int
	Err       error
}

// RoundSample is one seller's view of one round (leakage and timing
// audits): its score, the extracted value, the extraction time and steps,
// and when it sent its commitment relative to the round start.
type RoundSample struct {
	Round, Seller int
	Family        string
	S, V          int64
	Extract       time.Duration
	Steps         int64
	CommitOffset  time.Duration
	RoundStart    time.Duration
}

// Env is the shared state of one auction.
type Env struct {
	Cfg       *Config
	Setup     *Setup
	Pol       *Policy
	PolDigest [32]byte
	Sid       [16]byte
	R         uint32
	Invited   []int
	X         [][]int64
	Sim       *simnet.Sim
	Fault     *Fault
	Rng       *rand.Rand

	mu  sync.Mutex
	Res *Result

	bound time.Duration // buyer's global deadline
}

func (e *Env) lock(f func(r *Result)) {
	e.mu.Lock()
	f(e.Res)
	e.mu.Unlock()
}

// Fault describes one injected violation (A01..A30) or the E8.4 aborts.
type Fault struct {
	ID          string
	Attacker    simnet.PartyID
	Colluder    simnet.PartyID
	TargetRound int          // first round in which the attacker participates (set lazily)
	Aborters    map[int]bool // E8.4: sellers that abort at their first round
	Variant     int
	mu          sync.Mutex
}

// Is reports whether party id runs violation class c.
func (f *Fault) Is(id simnet.PartyID, c string) bool {
	return f != nil && f.ID == c && f.Attacker == id
}

// markInjected records the first injection time.
func (e *Env) markInjected(at time.Duration, note string) {
	e.lock(func(r *Result) {
		if !r.Injected {
			r.Injected, r.InjectAt, r.InjectNote = true, at, note
		}
	})
}

// stopSignal unwinds an actor after an abort or when the simulation stops.
type stopSignal struct{}

// abortSignal carries a detected violation up to actor.run, which reports
// it after any enclosing computation has charged its time.
type abortSignal struct {
	phase, check string
	blame        simnet.PartyID
	round        int
}

// actor is the common part of every party.
type actor struct {
	env  *Env
	a    *simnet.Activity
	id   simnet.PartyID
	key  ed25519.PrivateKey
	opts *zk.Opts
}

func newActor(env *Env, a *simnet.Activity, id simnet.PartyID) *actor {
	x := &actor{env: env, a: a, id: id, key: env.Setup.Ids[id].Priv}
	x.opts = &zk.Opts{Run: a, Member: env.Cfg.Member}
	return x
}

// child returns an actor for a forked activity of the same party.
func (x *actor) child(a *simnet.Activity) *actor {
	c := *x
	c.a = a
	c.opts = &zk.Opts{Run: a, Member: x.env.Cfg.Member}
	return &c
}

// run executes fn and converts stop signals and panics.
func (x *actor) run(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(stopSignal); ok {
				return
			}
			if sig, ok := r.(abortSignal); ok {
				x.reportAbort(sig)
				return
			}
			x.env.lock(func(res *Result) {
				if res.Err == nil {
					res.Err = fmt.Errorf("%s: panic: %v", PartyName(x.id), r)
				}
			})
			x.env.Sim.Stop(fmt.Errorf("panic in %s", PartyName(x.id)))
		}
	}()
	fn()
}

func (x *actor) header(typ uint8, to simnet.PartyID, round int) Header {
	return Header{Type: typ, From: x.id, To: to, Sid: x.env.Sid, Fn: x.env.R, Round: uint16(round)}
}

func (x *actor) seal(typ uint8, to simnet.PartyID, round int, body []byte) []byte {
	return Seal(x.header(typ, to, round), body, x.key)
}

func (x *actor) send(to simnet.PartyID, typ uint8, round int, body []byte) {
	x.a.Send(to, typ, round, x.seal(typ, to, round, body))
}

func (x *actor) sendRaw(to simnet.PartyID, typ uint8, round int, data []byte) {
	x.a.Send(to, typ, round, data)
}

// recv waits for a message; a timeout blames `from`. timeout 0 = none.
func (x *actor) recv(f want, timeout time.Duration, from simnet.PartyID, phase string, round int) *simnet.Envelope {
	t0 := x.a.Now()
	e, err := x.a.Recv(f.f, timeout, f.from...)
	switch err {
	case nil:
		if timeout > 0 {
			x.noteWait(x.a.Now()-t0, timeout)
		}
		return e
	case simnet.ErrTimeout:
		x.abort(phase, "timeout", from, round)
	}
	panic(stopSignal{})
}

// noteWait records the smallest participant timeout T under which a wait
// of length w would not have timed out. Every timeout of the protocol is
// derived from the configured T as OfferWindow + T (offer acknowledgement),
// RelayTimeout = 5T, ReceiptTimeout = (SellerMsgs+1)·T, or T itself; a wait
// fails under T' when it exceeds the same expression in T'.
func (x *actor) noteWait(w, timeout time.Duration) {
	cfg := x.env.Cfg
	need := w
	switch timeout {
	case cfg.OfferWindow + cfg.Timeout:
		need = w - cfg.OfferWindow
		if need < 0 {
			need = 0
		}
	case cfg.RelayTimeout():
		need = w / 5
	case cfg.ReceiptTimeout():
		need = w / time.Duration(cfg.SellerMsgs()+1)
	}
	x.env.lock(func(r *Result) {
		if need > r.MaxWait {
			r.MaxWait = need
		}
	})
}

// open verifies a sealed message: signature of the claimed sender,
// session, type and round (the phase checks). A failure blames the
// transport-level sender, who forwarded an unauthenticated message.
func (x *actor) open(e *simnet.Envelope, phase string) (Header, []byte) {
	h, body, err := Open(e.Data, x.env.Setup.Pub)
	if err != nil {
		x.abort(phase, "decode/signature "+TypeName(e.Type)+": "+err.Error(), e.From, e.Round)
	}
	if h.Sid != x.env.Sid || h.Fn != x.env.R {
		x.abort(phase, "session binding "+TypeName(e.Type), h.From, e.Round)
	}
	if h.Type != e.Type || int(h.Round) != e.Round {
		x.abort(phase, "phase/round check "+TypeName(e.Type), h.From, e.Round)
	}
	return h, body
}

// abort reports a detected violation to the buyer and stops this actor.
func (x *actor) abort(phase, check string, blame simnet.PartyID, round int) {
	panic(abortSignal{phase: phase, check: check, blame: blame, round: round})
}

func (x *actor) reportAbort(sig abortSignal) {
	if x.id == IDBuyer {
		x.env.recordAbort(x.id, sig.phase, sig.check, int(sig.blame), x.a.Now())
		x.env.Sim.Stop(nil)
		return
	}
	var w codec.Writer
	w.Var([]byte(sig.phase))
	w.Var([]byte(sig.check))
	w.U16(uint16(sig.blame))
	w.U16(uint16(sig.round))
	w.U64(uint64(x.a.Now()))
	x.send(IDBuyer, MsgAbort, 0, w.B)
}

func (e *Env) recordAbort(by simnet.PartyID, phase, check string, blame int, at time.Duration) {
	e.lock(func(r *Result) {
		if r.Aborted || r.Completed {
			return
		}
		r.Aborted, r.Phase, r.Check, r.Blame, r.DetectedBy, r.DetectAt = true, phase, check, blame, int(by), at
	})
}

// flag records a rejected offer (the auction continues).
func (e *Env) flag(seller int, reason string, at time.Duration) {
	e.lock(func(r *Result) {
		if r.Flagged == nil {
			r.Flagged, r.FlagAt = map[int]string{}, map[int]time.Duration{}
		}
		if _, ok := r.Flagged[seller]; !ok {
			r.Flagged[seller], r.FlagAt[seller] = reason, at
		}
		r.Rejected++
	})
}

// want selects messages: a filter and the parties that can send them
// (nil: anyone). The sender set only narrows the simulator's
// synchronisation; it must include every party that can send a match.
type want struct {
	f    simnet.Filter
	from []simnet.PartyID
}

// recvW receives without the abort handling of recv.
func (x *actor) recvW(w want, timeout time.Duration) (*simnet.Envelope, error) {
	return x.a.Recv(w.f, timeout, w.from...)
}

func ofType(t uint8, round int, from ...simnet.PartyID) want {
	return want{f: func(e *simnet.Envelope) bool {
		if e.Type != t || (round >= 0 && e.Round != round) {
			return false
		}
		if len(from) == 0 {
			return true
		}
		for _, f := range from {
			if e.From == f {
				return true
			}
		}
		return false
	}, from: from}
}

// relayed selects a message of `orig` relayed by the auctioneer.
func relayed(typ uint8, round int, orig simnet.PartyID) want {
	return want{f: func(e *simnet.Envelope) bool {
		return e.Type == typ && e.Round == round && e.From == IDAuctioneer && len(e.Data) > 3 &&
			simnet.PartyID(binary.BigEndian.Uint16(e.Data[1:3])) == orig
	}, from: []simnet.PartyID{IDAuctioneer}}
}

func anyOf(ws ...want) want {
	var from []simnet.PartyID
	for _, w := range ws {
		if w.from == nil {
			from = nil
			break
		}
		from = append(from, w.from...)
	}
	return want{f: func(e *simnet.Envelope) bool {
		for _, w := range ws {
			if w.f(e) {
				return true
			}
		}
		return false
	}, from: from}
}
