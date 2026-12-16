package bgn

import (
	"math/big"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"
)

// TestUnderGC exercises exponentiation and the membership check from many
// goroutines while the collector runs continuously. It guards against the
// use-after-free of finalized GMP temporaries in the PBC wrapper (see
// third_party/pbc/PATCHED.md): an honest element must always pass.
func TestUnderGC(t *testing.T) {
	if testing.Short() {
		t.Skip("stress test")
	}
	sk := key(t)
	pk := sk.PK
	old := debug.SetGCPercent(1)
	defer debug.SetGCPercent(old)
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				runtime.GC()
			}
		}
	}()
	defer close(stop)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bad := 0
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				x := big.NewInt(int64(w*1000 + i + 1))
				e := pk.Exp(pk.ExpG(pk.RandZN()), x)
				d, err := pk.DecodeG1(pk.EncodeG1(e), MemberFull)
				c, _ := pk.EncRand(big.NewInt(int64(i % 50)))
				v, err2 := sk.DecG1(c, 64)
				if err != nil || d == nil || err2 != nil || v != int64(i%50) {
					mu.Lock()
					bad++
					mu.Unlock()
				}
			}
		}(w)
	}
	wg.Wait()
	if bad > 0 {
		t.Fatalf("%d of 2400 honest operations failed under GC", bad)
	}
}
