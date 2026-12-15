package protocol

import (
	"fmt"
	"os"
	"testing"

	"opera-sim/internal/simnet"
)

const testBits = 256

var testSetups = map[string]*Setup{}

func testSetup(t *testing.T, cfg *Config, corrupt map[int]string) *Setup {
	t.Helper()
	key := fmt.Sprintf("%d/%d/%v/%v", cfg.Bits, cfg.K, corrupt, cfg.Version.Family == FamV0)
	if corrupt == nil {
		if st := testSetups[key]; st != nil {
			return st
		}
	}
	dir := os.Getenv("OPERA_TEST_KEYS")
	st, err := NewSetup(cfg, cfg.K, SetupOptions{Corrupt: corrupt, KeyCache: dir})
	if err != nil {
		t.Fatal(err)
	}
	if corrupt == nil {
		testSetups[key] = st
	}
	return st
}

func testConfig(t *testing.T, version, tour string, k int) *Config {
	t.Helper()
	cfg := Defaults()
	v, err := ParseVersion(version)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Version, cfg.Tournament, cfg.K, cfg.D, cfg.W, cfg.Bits = v, tour, k, 3, 16, testBits
	cfg.ID = version + "/" + tour
	return &cfg
}

func TestHonestAuctions(t *testing.T) {
	versions := []string{"V0", "V1-16", "V2-16", "V3-16", "V2/-tok", "V2/-xk", "V2/-in", "V1-Ideal", "V2-Ideal", "V3-Ideal"}
	for _, ver := range versions {
		for _, tour := range []string{"LIN", "BKT"} {
			for _, k := range []int{1, 2, 5} {
				ver, tour, k := ver, tour, k
				t.Run(fmt.Sprintf("%s/%s/k=%d", ver, tour, k), func(t *testing.T) {
					cfg := testConfig(t, ver, tour, k)
					st := testSetup(t, cfg, nil)
					for a := 0; a < 2; a++ {
						res, err := RunAuction(cfg, st, 0, a, RunOptions{})
						if err != nil {
							t.Fatal(err)
						}
						if res.Err != nil || res.Aborted || !res.Completed {
							t.Fatalf("auction %d: completed=%v aborted=%v (%s: %s, blame %s) err=%v", a, res.Completed, res.Aborted, res.Phase, res.Check, PartyName(simnet.PartyID(res.Blame)), res.Err)
						}
						if res.Winner != res.Expected {
							t.Fatalf("auction %d: winner %d, expected %d (scores %v, sigma %v)", a, res.Winner, res.Expected, res.Scores, res.Sigma)
						}
						if len(res.Matches) != k-1 {
							t.Fatalf("auction %d: %d matches for k=%d", a, len(res.Matches), k)
						}
						if res.Total <= 0 {
							t.Fatalf("no total time")
						}
					}
				})
			}
		}
	}
}

func TestWidthRefused(t *testing.T) {
	cfg := testConfig(t, "V2-8", "LIN", 3)
	if err := cfg.Validate(); err == nil {
		t.Fatal("w=8 < w_min accepted")
	}
	cfg = testConfig(t, "V2-14", "LIN", 3)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("w=14 refused: %v", err)
	}
	cfg = testConfig(t, "V2-P", "LIN", 3)
	if err := cfg.Validate(); err == nil {
		t.Fatal("V2-P accepted")
	}
}

func TestTies(t *testing.T) {
	for _, tour := range []string{"LIN", "BKT"} {
		cfg := testConfig(t, "V2-16", tour, 4)
		st := testSetup(t, cfg, nil)
		pol, X, err := BuildPolicy(cfg, NewRand(5))
		if err != nil {
			t.Fatal(err)
		}
		for i := range X {
			X[i] = append([]int64(nil), X[0]...)
		}
		res, err := RunAuction(cfg, st, 0, 0, RunOptions{Policy: pol, X: X})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Completed || res.Winner != 0 || res.Expected != 0 {
			t.Fatalf("%s ties: completed=%v winner=%d expected=%d (%s %s)", tour, res.Completed, res.Winner, res.Expected, res.Phase, res.Check)
		}
	}
}

// TestNoSellers: with no seller the auction completes with "no winner"
// and the buyer accepts the certificate.
func TestNoSellers(t *testing.T) {
	for _, ver := range []string{"V0", "V1-16", "V2-16", "V3-16"} {
		cfg := testConfig(t, ver, "LIN", 2)
		st := testSetup(t, cfg, nil)
		cfg.K = 0
		res, err := RunAuction(cfg, st, 0, 0, RunOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !res.Completed || res.Winner != -1 || !res.Correct() {
			t.Fatalf("%s: completed=%v winner=%d (%s %s)", ver, res.Completed, res.Winner, res.Phase, res.Check)
		}
	}
}

// TestViolations injects every violation class and checks that it is
// detected (abort or offer rejection) and attributed to the attacker.
// A30 (a delay below the timeout) is not a violation: the auction must
// complete with the right winner.
func TestViolations(t *testing.T) {
	for _, ver := range []string{"V2-16", "V1-16", "V3-16"} {
		for _, c := range AllFaults() {
			ver, c := ver, c
			v, _ := ParseVersion(ver)
			if !FaultApplies(c, v) {
				continue
			}
			t.Run(ver+"/"+c, func(t *testing.T) {
				injected := false
				for seed := int64(1); seed <= 8 && !injected; seed++ {
					cfg := testConfig(t, ver, "LIN", 4)
					cfg.Fault, cfg.Seed = c, seed
					var corrupt map[int]string
					if in(c, SetupFaults) {
						corrupt = SetupCorruption(cfg, 0)
					}
					st := testSetup(t, cfg, corrupt)
					res, err := RunAuction(cfg, st, 0, 0, RunOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if res.Err != nil {
						t.Fatalf("seed %d: error %v", seed, res.Err)
					}
					if !res.Injected {
						continue // condition of the attack not met (A24: high score)
					}
					injected = true
					f := res.Fault
					det, blamed, _, how := res.Detection(f)
					switch c {
					case "A30":
						if !res.Completed || !res.Correct() || res.Aborted {
							t.Fatalf("A30: completed=%v correct=%v aborted=%v (%s %s) blame=%s by=%s at=%v attacker=%s", res.Completed, res.Correct(), res.Aborted, res.Phase, res.Check, PartyName(simnet.PartyID(res.Blame)), PartyName(simnet.PartyID(res.DetectedBy)), res.DetectAt, PartyName(f.Attacker))
						}
						return
					}
					if !det {
						t.Fatalf("seed %d: %s not detected (completed=%v winner=%d expected=%d note=%q)", seed, c, res.Completed, res.Winner, res.Expected, res.InjectNote)
					}
					if blamed != f.Attacker {
						t.Fatalf("seed %d: %s blamed %s, attacker %s (%s: %s %s)", seed, c, PartyName(blamed), PartyName(f.Attacker), how, res.Phase, res.Check)
					}
					if res.Completed && how == "abort" {
						t.Fatalf("completed and aborted")
					}
					t.Logf("%s: %s by %s at %v (%s: %s)", c, how, PartyName(simnet.PartyID(res.DetectedBy)), res.DetectAt, res.Phase, res.Check)
				}
				if !injected {
					t.Skipf("%s: attack condition never met in 8 seeds", c)
				}
			})
		}
	}
}
