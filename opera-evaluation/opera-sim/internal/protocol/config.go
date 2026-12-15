// Package protocol implements the OPERA parties (buyer, auctioneer with
// the admission role, comparison functionality, sellers), the protocol
// versions of the evaluation (V0, V1-w, V2-w, V3-w, the ablations V2/-tok,
// V2/-xk, V2/-in and the Vx-Ideal variants), linear and bracket
// tournaments, receipts, the final certificate and the violation classes
// A01–A30.
package protocol

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"opera-sim/internal/bgn"
	"opera-sim/internal/simnet"
)

// Family is the protocol family.
type Family int

const (
	FamV0 Family = iota // plaintext reference
	FamV1               // encrypted offers, direct commitments, w-bit winner proof
	FamV2               // full OPERA
	FamV3               // direct-score commitment with input binding
)

func (f Family) String() string { return [...]string{"V0", "V1", "V2", "V3"}[f] }

// Version is a protocol version with its options.
type Version struct {
	Name   string
	Family Family
	W      int  // comparison width w (0 = take from the configuration)
	NoTok  bool // V2/-tok: ideal round-token check
	NoXK   bool // V2/-xk: ideal cross-key check
	NoIn   bool // V2/-in: ideal input-binding check
	Ideal  bool // Vx-Ideal: ideal F_cmp^bind, no receipt evidence χ
	Prime  bool // V2-P (prime-order backend): not implemented
}

// ParseVersion parses names such as V0, V1-16, V2-32, V3-24, V2/-tok,
// V2/-xk, V2/-in, V1-Ideal, V2-Ideal and V2-P.
func ParseVersion(s string) (Version, error) {
	v := Version{Name: s}
	str := strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(str, "V0"):
		v.Family = FamV0
		return v, nil
	case strings.HasPrefix(str, "V1"):
		v.Family = FamV1
	case strings.HasPrefix(str, "V2"):
		v.Family = FamV2
	case strings.HasPrefix(str, "V3"):
		v.Family = FamV3
	default:
		return v, fmt.Errorf("unknown version %q", s)
	}
	rest := str[2:]
	switch rest {
	case "":
	case "/-tok":
		v.NoTok = true
	case "/-xk":
		v.NoXK = true
	case "/-in":
		v.NoIn = true
	case "-Ideal":
		v.Ideal = true
	case "-P":
		v.Prime = true
	default:
		if !strings.HasPrefix(rest, "-") {
			return v, fmt.Errorf("unknown version %q", s)
		}
		w, err := strconv.Atoi(rest[1:])
		if err != nil {
			return v, fmt.Errorf("unknown version %q", s)
		}
		v.W = w
	}
	if (v.NoTok || v.NoXK || v.NoIn) && v.Family != FamV2 {
		return v, fmt.Errorf("ablations apply to V2 only: %q", s)
	}
	return v, nil
}

// Config is one experiment configuration (one row of experiment_matrix.csv
// or a command line).
type Config struct {
	ID         string
	Version    Version
	Tournament string // LIN or BKT
	K, D, W    int
	Bits       int
	Br         int64
	Amax, Emax int64
	Workload   string
	TraceCSV   string

	Net            simnet.NetModel
	Cores          int
	SellerSlowdown float64 // >1 emulates slower seller hardware (T4)
	Member         bgn.Membership
	ConstTimeBSGS  bool
	FixedCost      map[string]time.Duration // fixed durations of named steps (network experiments)

	Timeout     time.Duration // participant timeout of F_exec
	OfferWindow time.Duration // submission window
	PreCheck    bool          // cheap pre-checks before offer-proof verification
	MaxStrikes  int           // invalid offers per seller before it is ignored (0 = unlimited)

	Fault      string  // violation class A01..A30 ("" = honest)
	FaultFrac  float64 // fraction of corrupted sellers (E8.4 aborts)
	FloodCount int     // invalid offers sent by A29
	FloodCheap bool    // A29 sends garbage instead of near-valid offers

	SkewMax      time.Duration // benign fault: seller clock skew (uniform in ±SkewMax)
	RestartProb  float64       // benign fault: seller restart between rounds
	RestartDelay time.Duration

	LogSecrets bool // record S and v per round (leakage/timing audits only)
	Seed       int64
}

// Defaults returns the default configuration of the evaluation
// (k=20, d=6, w=32, |N|=3072, B_r=1000, A=E=8, V2-32, LIN).
func Defaults() Config {
	v, _ := ParseVersion("V2-32")
	return Config{
		ID: "default", Version: v, Tournament: "LIN", K: 20, D: 6, W: 32, Bits: 3072,
		Br: 1000, Amax: 8, Emax: 8, Workload: "uniform",
		Net:   simnet.NetModel{Default: simnet.LinkSpec{OneWay: 150 * time.Microsecond, BWMbps: 10000}},
		Cores: 2, SellerSlowdown: 1, Member: bgn.MemberFull,
		Timeout: 120 * time.Second, OfferWindow: 600 * time.Second, PreCheck: true,
		FloodCount: 20, RestartDelay: 2 * time.Second, Seed: 1,
	}
}

// Width returns the comparison width w in effect.
func (c *Config) Width() int {
	if c.Version.W > 0 {
		return c.Version.W
	}
	return c.W
}

// VBound is the bound of the values the comparison sees:
// B_aff = 2·A_max·B_r + E_max² for V2, B_r for V1 and V3.
func (c *Config) VBound() int64 {
	if c.Version.Family == FamV2 {
		return 2*c.Amax*c.Br + c.Emax*c.Emax
	}
	return c.Br
}

// WMin is the minimum width: bits of VBound.
func (c *Config) WMin() int { return big.NewInt(c.VBound()).BitLen() }

// Validate checks the configuration; it refuses w < w_min (E1.4).
func (c *Config) Validate() error {
	if c.Version.Prime {
		return fmt.Errorf("version %s (prime-order backend) is not implemented in this simulator", c.Version.Name)
	}
	if c.K < 0 {
		return fmt.Errorf("k=%d", c.K)
	}
	if c.D < 1 || c.D > 64 {
		return fmt.Errorf("d=%d out of range", c.D)
	}
	if c.Br < 1 || c.Amax < 1 || c.Emax < 0 {
		return fmt.Errorf("bad bounds B_r=%d A_max=%d E_max=%d", c.Br, c.Amax, c.Emax)
	}
	if c.Version.Family != FamV0 {
		if w := c.Width(); w < c.WMin() {
			return fmt.Errorf("setup refused: w=%d < w_min=%d (B_aff=%d)", w, c.WMin(), c.VBound())
		}
		if c.Width() > 128 {
			return fmt.Errorf("w=%d too large", c.Width())
		}
		if c.Bits < 128 {
			return fmt.Errorf("modulus %d too small", c.Bits)
		}
		// Plaintexts must not wrap modulo q2 (|q2| = |N|/2).
		if big.NewInt(c.VBound()).BitLen()+2 >= c.Bits/2 {
			return fmt.Errorf("bounds too large for |N|=%d", c.Bits)
		}
	}
	if c.Tournament != "LIN" && c.Tournament != "BKT" {
		return fmt.Errorf("tournament %q (want LIN or BKT)", c.Tournament)
	}
	return nil
}

// Party identifiers.
const (
	IDBuyer      simnet.PartyID = 0
	IDAuctioneer simnet.PartyID = 1
	IDComparator simnet.PartyID = 2
	IDSeller0    simnet.PartyID = 3
)

// SellerID maps a seller index to its party ID.
func SellerID(i int) simnet.PartyID { return IDSeller0 + simnet.PartyID(i) }

// SellerIndex maps a party ID to a seller index (-1 if not a seller).
func SellerIndex(id simnet.PartyID) int {
	if id < IDSeller0 {
		return -1
	}
	return int(id - IDSeller0)
}

// PartyName returns a stable party name for logs.
func PartyName(id simnet.PartyID) string {
	switch id {
	case IDBuyer:
		return "buyer"
	case IDAuctioneer:
		return "auctioneer"
	case IDComparator:
		return "comparator"
	case 0xffff:
		return "none"
	}
	return fmt.Sprintf("seller-%03d", SellerIndex(id))
}
