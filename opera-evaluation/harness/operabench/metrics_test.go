package operabench

import (
	"encoding/csv"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecorderWritesSchema(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "m.csv")
	rec, err := NewRecorder(path, Context{RunID: "r1", ConfigID: "RQ2-k20", Restart: 2,
		Party: "seller-03", Role: "seller"})
	if err != nil {
		t.Fatal(err)
	}
	rec.SetAuction(7)
	done := rec.Span("round.extract", 4)
	x := 0
	for i := 0; i < 2_000_000; i++ { // burn a little CPU
		x += i
	}
	_ = x
	time.Sleep(2 * time.Millisecond)
	done()
	if err := rec.Value("size.receipt", 4, 46407, "bytes"); err != nil {
		t.Fatal(err)
	}
	if err := rec.Resources("end"); err != nil {
		t.Fatal(err)
	}
	var tc TypeCounters
	tc.For("offer").AddMessage(true, 1200)
	tc.For("offer").AddMessage(false, 1300)
	if err := tc.WriteAll(rec, "msg."); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}

	// re-open appends without a second header
	rec2, err := NewRecorder(path, Context{RunID: "r2"})
	if err != nil {
		t.Fatal(err)
	}
	_ = rec2.Value("x", 0, 1, "")
	_ = rec2.Close()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 6 {
		t.Fatalf("want header + 5 rows, got %d", len(rows))
	}
	if len(rows[0]) != len(Header) || rows[0][0] != "run_id" {
		t.Fatalf("bad header %v", rows[0])
	}
	col := map[string]int{}
	for i, h := range Header {
		col[h] = i
	}
	span := rows[1]
	if span[col["kind"]] != "span" || span[col["name"]] != "round.extract" ||
		span[col["round"]] != "4" || span[col["auction"]] != "7" {
		t.Fatalf("bad span row %v", span)
	}
	if span[col["wall_ns"]] == "" {
		t.Fatal("span without wall time")
	}
	if rows[2][col["value"]] != "46407" {
		t.Fatalf("bad value row %v", rows[2])
	}
	if rows[3][col["rss_hwm_kb"]] == "" {
		t.Fatalf("no peak RSS on Linux: %v", rows[3])
	}
	if rows[4][col["bytes_sent"]] != "1200" || rows[4][col["msgs_recv"]] != "1" {
		t.Fatalf("bad traffic row %v", rows[4])
	}
}

func TestCountingConn(t *testing.T) {
	a, b := net.Pipe()
	var ca, cb Counters
	wa := &CountingConn{Conn: a, C: &ca}
	wb := &CountingConn{Conn: b, C: &cb}
	go func() {
		_, _ = wa.Write(make([]byte, 1000))
		_ = wa.Close()
	}()
	n, err := io.Copy(io.Discard, wb)
	if err != nil || n != 1000 {
		t.Fatalf("copy: %d %v", n, err)
	}
	if s := ca.Snapshot(); s.BytesSent != 1000 {
		t.Fatalf("sent %d", s.BytesSent)
	}
	if s := cb.Snapshot(); s.BytesRecv != 1000 {
		t.Fatalf("recv %d", s.BytesRecv)
	}
}
