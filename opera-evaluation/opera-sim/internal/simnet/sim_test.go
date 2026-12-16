package simnet

import (
	"testing"
	"time"

	"opera-sim/internal/metrics"
)

func spin(d time.Duration) {
	t0 := threadCPU()
	x := 0
	for threadCPU()-t0 < d {
		x++
	}
	_ = x
}

func TestLatencyAndTimeout(t *testing.T) {
	s := New(NetModel{Default: LinkSpec{OneWay: 50 * time.Millisecond}}, nil, metrics.Labels{})
	a := s.AddParty(1, "a", "x", 1, 1)
	b := s.AddParty(2, "b", "x", 1, 1)
	var gotAt, timeoutAt time.Duration
	var gotErr error
	s.Start(a, 0, func(x *Activity) {
		x.Compute("work", 0, func() { spin(20 * time.Millisecond) })
		x.Send(2, 1, 0, make([]byte, 100))
	})
	s.Start(b, 0, func(x *Activity) {
		if _, err := x.Recv(func(e *Envelope) bool { return e.Type == 1 }, time.Second); err != nil {
			t.Error(err)
		}
		gotAt = x.Now()
		_, gotErr = x.Recv(func(e *Envelope) bool { return e.Type == 2 }, 300*time.Millisecond)
		timeoutAt = x.Now()
	})
	s.Wait()
	if gotAt < 70*time.Millisecond || gotAt > 80*time.Millisecond {
		t.Fatalf("arrival at %v, want ~70ms", gotAt)
	}
	if gotErr != ErrTimeout || timeoutAt != gotAt+300*time.Millisecond {
		t.Fatalf("timeout %v at %v", gotErr, timeoutAt)
	}
}

func TestParallelMakespan(t *testing.T) {
	s := New(NetModel{}, nil, metrics.Labels{})
	p := s.AddParty(1, "p", "x", 4, 1)
	var d time.Duration
	s.Start(p, 0, func(x *Activity) {
		d = x.Compute("par", 0, func() {
			x.Do(8, func(int) { spin(10 * time.Millisecond) })
		})
	})
	s.Wait()
	// 8 tasks of 10 ms on 4 cores: ~20 ms (plus small overhead).
	if d < 19*time.Millisecond || d > 26*time.Millisecond {
		t.Fatalf("makespan %v, want ~20ms", d)
	}
}

func TestDeadlockDetection(t *testing.T) {
	s := New(NetModel{}, nil, metrics.Labels{})
	p := s.AddParty(1, "p", "x", 1, 1)
	var err error
	s.Start(p, 0, func(x *Activity) { _, err = x.Recv(func(*Envelope) bool { return true }, 0) })
	s.Wait()
	if err != ErrStopped || s.Err() != ErrDeadlock {
		t.Fatalf("got %v / %v", err, s.Err())
	}
}

func TestBandwidthAndFIFO(t *testing.T) {
	s := New(NetModel{Default: LinkSpec{OneWay: time.Millisecond, BWMbps: 8}}, nil, metrics.Labels{})
	a := s.AddParty(1, "a", "x", 1, 1)
	b := s.AddParty(2, "b", "x", 1, 1)
	var t1, t2 time.Duration
	s.Start(a, 0, func(x *Activity) {
		x.Send(2, 1, 0, make([]byte, 100000)) // ~100 ms at 8 Mb/s
		x.Send(2, 2, 0, make([]byte, 10))
	})
	s.Start(b, 0, func(x *Activity) {
		x.Recv(func(e *Envelope) bool { return e.Type == 2 }, 0)
		t2 = x.Now()
		x.Recv(func(e *Envelope) bool { return e.Type == 1 }, 0)
		t1 = x.Now()
	})
	s.Wait()
	if t1 < 100*time.Millisecond || t2 < t1-time.Millisecond {
		t.Fatalf("serialisation/FIFO: big at %v, small at %v", t1, t2)
	}
}

func TestForkJoinTimeout(t *testing.T) {
	s := New(NetModel{}, nil, metrics.Labels{})
	p := s.AddParty(1, "p", "x", 1, 1)
	var end time.Duration
	s.Start(p, 0, func(x *Activity) {
		c1 := x.Fork(func(c *Activity) { c.Sleep(100 * time.Millisecond) })
		c2 := x.Fork(func(c *Activity) { c.Recv(func(*Envelope) bool { return true }, 250*time.Millisecond) })
		x.Join(c1, c2)
		end = x.Now()
	})
	s.Wait()
	if end != 250*time.Millisecond {
		t.Fatalf("join clock %v", end)
	}
}

// TestCausality: a receiver that accepts messages from several senders
// must get them in virtual-time order even when a later (virtual) message
// is produced first in real time.
func TestCausality(t *testing.T) {
	s := New(NetModel{Default: LinkSpec{OneWay: time.Millisecond}}, nil, metrics.Labels{})
	a := s.AddParty(1, "a", "x", 1, 1)
	b := s.AddParty(2, "b", "x", 1, 1)
	r := s.AddParty(3, "r", "x", 1, 1)
	var order []PartyID
	var clocks []time.Duration
	s.Start(a, 0, func(x *Activity) {
		x.Compute("slow", 0, func() { spin(30 * time.Millisecond) }) // virtual 30 ms, real 30 ms
		x.Send(3, 1, 0, nil)
	})
	s.Start(b, 0, func(x *Activity) {
		x.Sleep(5 * time.Second) // virtual 5 s, real ~0
		x.Send(3, 1, 0, nil)
	})
	s.Start(r, 0, func(x *Activity) {
		for i := 0; i < 2; i++ {
			e, err := x.Recv(func(e *Envelope) bool { return e.Type == 1 }, 2*time.Second)
			if err != nil {
				order = append(order, 0)
				clocks = append(clocks, x.Now())
				continue
			}
			order = append(order, e.From)
			clocks = append(clocks, x.Now())
		}
	})
	s.Wait()
	// First a's message at ~31 ms; then the 2 s timeout fires at ~2.031 s
	// because b's message arrives at 5.001 s.
	if len(order) != 2 || order[0] != 1 || order[1] != 0 {
		t.Fatalf("order %v clocks %v", order, clocks)
	}
	if clocks[1] < 2*time.Second || clocks[1] > 2*time.Second+40*time.Millisecond {
		t.Fatalf("timeout at %v", clocks[1])
	}
}

// TestCoreContention: two activities of a one-core party cannot compute
// at the same virtual time.
func TestCoreContention(t *testing.T) {
	s := New(NetModel{}, nil, metrics.Labels{})
	p := s.AddParty(1, "p", "x", 1, 1)
	var end time.Duration
	s.Start(p, 0, func(x *Activity) {
		c1 := x.Fork(func(c *Activity) { c.Compute("a", 0, func() { spin(10 * time.Millisecond) }) })
		c2 := x.Fork(func(c *Activity) { c.Compute("b", 0, func() { spin(10 * time.Millisecond) }) })
		x.Join(c1, c2)
		end = x.Now()
	})
	s.Wait()
	if end < 19*time.Millisecond || end > 25*time.Millisecond {
		t.Fatalf("two 10 ms tasks on one core end at %v, want ~20 ms", end)
	}
}

// TestStartGate: an initial activity must not run before the other initial
// activities exist. Otherwise a receive from any sender sees no possible
// sender and times out, although a message is sent at virtual time 0.
func TestStartGate(t *testing.T) {
	s := New(NetModel{Default: LinkSpec{OneWay: time.Millisecond}}, nil, metrics.Labels{})
	a := s.AddParty(1, "a", "x", 1, 1)
	b := s.AddParty(2, "b", "x", 1, 1)
	var err error
	var at time.Duration
	s.Start(a, 0, func(x *Activity) {
		_, err = x.Recv(func(e *Envelope) bool { return e.Type == 1 }, 10*time.Second)
		at = x.Now()
	})
	time.Sleep(50 * time.Millisecond) // without the gate, a is blocked by now
	s.Start(b, 0, func(x *Activity) { x.Send(1, 1, 0, []byte("x")) })
	s.Wait()
	if err != nil || at > 10*time.Millisecond {
		t.Fatalf("receive: err=%v at %v, want the message at ~1ms", err, at)
	}
}
