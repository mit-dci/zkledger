// Package metrics writes the CSV rows of EVALUATION_PLAN.md §4 (the schema
// of harness/operabench, so analysis/aggregate.py reads simulator and
// prototype logs alike). One Sink is shared by all parties of a process;
// every row carries its own party, role and auction.
package metrics

import (
	"encoding/csv"
	"os"
	"runtime"
	"strconv"
	"sync"

	"operabench/operabench"
)

// Labels identify the run a row belongs to.
type Labels struct {
	RunID    string
	ConfigID string
	Restart  int
	Auction  int
}

// Row is one CSV row. Times are nanoseconds; in virtual-time runs TStart
// and Wall are virtual (simulated) times, CPU columns are measured.
type Row struct {
	Labels
	Party, Role, Kind, Name string
	Round                   int
	TStart, Wall            int64
	CPUUser, CPUSys         int64
	BytesSent, BytesRecv    int64
	MsgsSent, MsgsRecv      int64
	RSSkB, HeapB, GCP99     int64
	Value                   float64
	HasValue                bool
	Note                    string
}

// Sink is a concurrency-safe CSV writer. A nil *Sink discards rows.
type Sink struct {
	mu sync.Mutex
	f  *os.File
	w  *csv.Writer
	n  int64
}

// Open creates or appends to path ("" returns a nil sink).
func Open(path string) (*Sink, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	s := &Sink{f: f, w: csv.NewWriter(f)}
	if st.Size() == 0 {
		s.w.Write(operabench.Header)
	}
	return s, nil
}

// Header returns the schema.
func Header() []string { return operabench.Header }

func i64(v int64) string { return strconv.FormatInt(v, 10) }

// Write appends a row.
func (s *Sink) Write(r Row) {
	if s == nil {
		return
	}
	val := ""
	if r.HasValue {
		val = strconv.FormatFloat(r.Value, 'g', 10, 64)
	}
	rec := []string{
		r.RunID, r.ConfigID, strconv.Itoa(r.Restart), strconv.Itoa(r.Auction),
		r.Party, r.Role, r.Kind, r.Name, strconv.Itoa(r.Round),
		i64(r.TStart), i64(r.Wall), i64(r.CPUUser), i64(r.CPUSys),
		i64(r.BytesSent), i64(r.BytesRecv), i64(r.MsgsSent), i64(r.MsgsRecv),
		i64(r.RSSkB), i64(r.HeapB), i64(r.GCP99), val, r.Note,
	}
	s.mu.Lock()
	s.w.Write(rec)
	s.n++
	if s.n%512 == 0 {
		s.w.Flush()
	}
	s.mu.Unlock()
}

// Flush writes buffered rows.
func (s *Sink) Flush() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.w.Flush()
	s.mu.Unlock()
}

// Close flushes and closes the file.
func (s *Sink) Close() error {
	if s == nil {
		return nil
	}
	s.Flush()
	return s.f.Close()
}

// Resources returns a resource row (peak RSS, heap, GC pause p99).
func Resources(l Labels, party, role, name string) Row {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return Row{Labels: l, Party: party, Role: role, Kind: "resource", Name: name,
		RSSkB: operabench.PeakRSSkB(), HeapB: int64(ms.HeapInuse), GCP99: gcPauseP99(&ms)}
}

func gcPauseP99(ms *runtime.MemStats) int64 {
	n := int(ms.NumGC)
	if n == 0 {
		return 0
	}
	if n > len(ms.PauseNs) {
		n = len(ms.PauseNs)
	}
	p := make([]uint64, n)
	copy(p, ms.PauseNs[:n])
	for i := 1; i < n; i++ { // insertion sort, n <= 256
		for j := i; j > 0 && p[j] < p[j-1]; j-- {
			p[j], p[j-1] = p[j-1], p[j]
		}
	}
	return int64(p[(n*99)/100])
}
