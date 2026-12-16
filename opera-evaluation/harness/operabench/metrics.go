// Package operabench is a small, dependency-free instrumentation layer for
// the OPERA evaluation (Section 7.1.4 of the redesigned evaluation). Every
// party process creates one Recorder, wraps its connections with
// CountingConn, and brackets protocol phases with Recorder.Span. All rows go
// to one CSV file per process with the schema of EVALUATION_PLAN.md §4, so
// analysis/aggregate.py can combine runs from all parties and testbeds.
//
// The package only uses the standard library and works with Go 1.21.
package operabench

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Header is the CSV schema shared by every party (see EVALUATION_PLAN.md).
var Header = []string{
	"run_id", "config_id", "restart", "auction", "party", "role",
	"kind", "name", "round", "t_start_ns", "wall_ns", "cpu_user_ns",
	"cpu_sys_ns", "bytes_sent", "bytes_recv", "msgs_sent", "msgs_recv",
	"rss_hwm_kb", "heap_inuse_b", "gc_pause_p99_ns", "value", "note",
}

// Context identifies the run a Recorder writes for.
type Context struct {
	RunID    string // unique per process start
	ConfigID string // row of experiment_matrix.csv
	Restart  int
	Party    string // e.g. "seller-07"
	Role     string // buyer | auctioneer | admission | seller
}

// Recorder writes metric rows. It is safe for concurrent use.
type Recorder struct {
	mu      sync.Mutex
	w       *csv.Writer
	f       io.Closer
	ctx     Context
	auction int
	epoch   time.Time
}

// NewRecorder creates (or appends to) the CSV file at path.
func NewRecorder(path string, ctx Context) (*Recorder, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	r := &Recorder{w: csv.NewWriter(f), f: f, ctx: ctx, epoch: time.Now()}
	if st.Size() == 0 {
		if err := r.w.Write(Header); err != nil {
			f.Close()
			return nil, err
		}
	}
	return r, nil
}

// SetAuction sets the auction index written on subsequent rows.
func (r *Recorder) SetAuction(i int) {
	r.mu.Lock()
	r.auction = i
	r.mu.Unlock()
}

// Close flushes and closes the file.
func (r *Recorder) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.w.Flush()
	if err := r.w.Error(); err != nil {
		r.f.Close()
		return err
	}
	return r.f.Close()
}

// Row is one metric record; zero fields are written as empty cells.
type Row struct {
	Kind, Name, Note       string
	Round                  int
	Start                  time.Time
	Wall                   time.Duration
	CPUUser, CPUSys        time.Duration
	BytesSent, BytesRecv   int64
	MsgsSent, MsgsRecv     int64
	RSSHWMkB, HeapInuse    int64
	GCPauseP99             time.Duration
	Value                  float64
	HasValue, HasResources bool
}

func itoa(v int64) string {
	if v == 0 {
		return ""
	}
	return strconv.FormatInt(v, 10)
}

// Write appends one row.
func (r *Recorder) Write(row Row) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	start := ""
	if !row.Start.IsZero() {
		start = strconv.FormatInt(row.Start.Sub(r.epoch).Nanoseconds(), 10)
	}
	val := ""
	if row.HasValue {
		val = strconv.FormatFloat(row.Value, 'g', -1, 64)
	}
	round := ""
	if row.Round > 0 {
		round = strconv.Itoa(row.Round)
	}
	rec := []string{
		r.ctx.RunID, r.ctx.ConfigID, strconv.Itoa(r.ctx.Restart),
		strconv.Itoa(r.auction), r.ctx.Party, r.ctx.Role,
		row.Kind, row.Name, round, start, itoa(row.Wall.Nanoseconds()),
		itoa(row.CPUUser.Nanoseconds()), itoa(row.CPUSys.Nanoseconds()),
		itoa(row.BytesSent), itoa(row.BytesRecv), itoa(row.MsgsSent),
		itoa(row.MsgsRecv), itoa(row.RSSHWMkB), itoa(row.HeapInuse),
		itoa(row.GCPauseP99.Nanoseconds()), val, row.Note,
	}
	if err := r.w.Write(rec); err != nil {
		return err
	}
	r.w.Flush()
	return r.w.Error()
}

// Span measures one protocol phase. Use as
//
//	done := rec.Span("round.token_gen", t)
//	... work ...
//	done()
//
// Wall time comes from the monotonic clock; CPU time is process-wide
// (getrusage RUSAGE_SELF), so run one party per process and do not overlap
// spans of different phases if per-phase CPU time matters.
func (r *Recorder) Span(name string, round int) func() {
	start := time.Now()
	u0, s0 := CPUTimes()
	return func() {
		wall := time.Since(start)
		u1, s1 := CPUTimes()
		_ = r.Write(Row{Kind: "span", Name: name, Round: round, Start: start,
			Wall: wall, CPUUser: u1 - u0, CPUSys: s1 - s0})
	}
}

// Value records a scalar (e.g. a proof size in bytes, an outcome bit).
func (r *Recorder) Value(name string, round int, v float64, note string) error {
	return r.Write(Row{Kind: "value", Name: name, Round: round, Start: time.Now(),
		Value: v, HasValue: true, Note: note})
}

// Resources records a snapshot of process resources: CPU since start, peak
// RSS, Go heap in use and the p99 of recent GC pauses.
func (r *Recorder) Resources(name string) error {
	u, s := CPUTimes()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return r.Write(Row{Kind: "resources", Name: name, Start: time.Now(),
		CPUUser: u, CPUSys: s, RSSHWMkB: PeakRSSkB(),
		HeapInuse: int64(ms.HeapInuse), GCPauseP99: gcPauseP99(&ms)})
}

// Traffic records the counters of a CountingConn (per peer or per type).
func (r *Recorder) Traffic(name string, c *Counters) error {
	s := c.Snapshot()
	return r.Write(Row{Kind: "traffic", Name: name, Start: time.Now(),
		BytesSent: s.BytesSent, BytesRecv: s.BytesRecv,
		MsgsSent: s.MsgsSent, MsgsRecv: s.MsgsRecv})
}

// CPUTimes returns user and system CPU time of this process.
func CPUTimes() (user, sys time.Duration) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0
	}
	return time.Duration(ru.Utime.Nano()), time.Duration(ru.Stime.Nano())
}

// PeakRSSkB returns VmHWM from /proc/self/status (Linux), or 0.
func PeakRSSkB() int64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, _ := strconv.ParseInt(fields[1], 10, 64)
				return v
			}
		}
	}
	return 0
}

func gcPauseP99(ms *runtime.MemStats) time.Duration {
	n := int(ms.NumGC)
	if n == 0 {
		return 0
	}
	if n > len(ms.PauseNs) {
		n = len(ms.PauseNs)
	}
	p := make([]uint64, n)
	copy(p, ms.PauseNs[:n])
	sort.Slice(p, func(i, j int) bool { return p[i] < p[j] })
	idx := (99*n + 99) / 100
	if idx > n {
		idx = n
	}
	return time.Duration(p[idx-1])
}

// Counters accumulates traffic. One Counters may be shared by several
// connections (e.g. all connections of one party, or one message type).
type Counters struct {
	mu                   sync.Mutex
	bytesSent, bytesRecv int64
	msgsSent, msgsRecv   int64
}

// Snapshot is a copy of a Counters value.
type Snapshot struct{ BytesSent, BytesRecv, MsgsSent, MsgsRecv int64 }

// Snapshot returns the current totals.
func (c *Counters) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Snapshot{c.bytesSent, c.bytesRecv, c.msgsSent, c.msgsRecv}
}

// AddMessage counts one application message of the given direction and
// size. Call it from the message codec, where message boundaries are known;
// CountingConn only sees bytes.
func (c *Counters) AddMessage(sent bool, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sent {
		c.msgsSent++
		c.bytesSent += int64(size)
	} else {
		c.msgsRecv++
		c.bytesRecv += int64(size)
	}
}

// CountingConn wraps a net.Conn and counts bytes on the wire (after TLS if
// it wraps the raw TCP connection, before TLS if it wraps the tls.Conn).
type CountingConn struct {
	net.Conn
	C *Counters
}

func (c *CountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.C.mu.Lock()
		c.C.bytesRecv += int64(n)
		c.C.mu.Unlock()
	}
	return n, err
}

func (c *CountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.C.mu.Lock()
		c.C.bytesSent += int64(n)
		c.C.mu.Unlock()
	}
	return n, err
}

// TypeCounters keeps one Counters per message type ("offer", "token",
// "crosskey", "commit", "inproof", "receipt", "certificate", ...).
type TypeCounters struct {
	mu sync.Mutex
	m  map[string]*Counters
}

// For returns the counters of a message type, creating them on first use.
func (t *TypeCounters) For(msgType string) *Counters {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = make(map[string]*Counters)
	}
	c, ok := t.m[msgType]
	if !ok {
		c = &Counters{}
		t.m[msgType] = c
	}
	return c
}

// Names returns the message types counted so far, sorted.
func (t *TypeCounters) Names() []string {
	t.mu.Lock()
	names := make([]string, 0, len(t.m))
	for k := range t.m {
		names = append(names, k)
	}
	t.mu.Unlock()
	sort.Strings(names)
	return names
}

// WriteAll records one traffic row per message type, sorted by name.
func (t *TypeCounters) WriteAll(r *Recorder, prefix string) error {
	for _, n := range t.Names() {
		if err := r.Traffic(fmt.Sprintf("%s%s", prefix, n), t.For(n)); err != nil {
			return err
		}
	}
	return nil
}
