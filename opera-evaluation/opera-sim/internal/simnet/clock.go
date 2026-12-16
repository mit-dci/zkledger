package simnet

import (
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// MeasureMode selects how computations are timed.
type MeasureMode int

const (
	// ThreadCPU times each computation with CLOCK_THREAD_CPUTIME_ID on a
	// locked OS thread (default; robust to other parties sharing the host).
	ThreadCPU MeasureMode = iota
	// WallClock uses the monotonic wall clock (only meaningful when the
	// host is otherwise idle; used by the real-time TCP mode).
	WallClock
)

// Mode is the process-wide measurement mode.
var Mode = ThreadCPU

const clockThreadCPUTimeID = 3

func threadCPU() time.Duration {
	var ts syscall.Timespec
	_, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockThreadCPUTimeID, uintptr(unsafe.Pointer(&ts)), 0)
	if e != 0 {
		return 0
	}
	return time.Duration(ts.Nano())
}

// measure runs fn and returns its duration under the current mode.
func measure(fn func()) time.Duration {
	if Mode == WallClock {
		t0 := time.Now()
		fn()
		return time.Since(t0)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t0 := threadCPU()
	fn()
	return threadCPU() - t0
}

// Measure exposes the timer for micro-benchmarks.
func Measure(fn func()) time.Duration { return measure(fn) }
