// Package bgn implements the Boneh–Goh–Nissim cryptosystem on PBC type A1
// composite-order pairings, as OPERA uses it: each seller owns a key with
// N = q1*q2, g of order N, h of order q1, Enc(x;ρ) = g^x h^ρ, and the
// public value Z2 = e(g,g)^q1 that the input-binding proof needs.
//
// Plaintexts live in the order-q2 quotient; decryption raises to q1 and
// solves a bounded discrete logarithm with baby-step giant-step (bsgs.go).
// All exponents are reduced mod N, and negative exponents are handled by
// inversion so that short exponents stay short.
package bgn

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Nik-U/pbc"
)

// Membership selects how received group elements are checked.
type Membership int

const (
	// MemberFull rejects the identity and checks P^N = 1 (order-N subgroup).
	// PBC already maps off-curve encodings to the identity.
	MemberFull Membership = iota
	// MemberCurve rejects only the identity (that is, off-curve points).
	// It does not catch small-subgroup elements and is an ablation only.
	MemberCurve
	// MemberNone performs no check (fuzzing baselines only).
	MemberNone
)

// ParseMembership parses "full", "curve" or "none".
func ParseMembership(s string) (Membership, error) {
	switch strings.ToLower(s) {
	case "", "full":
		return MemberFull, nil
	case "curve":
		return MemberCurve, nil
	case "none":
		return MemberNone, nil
	}
	return 0, fmt.Errorf("bgn: unknown membership mode %q", s)
}

// ErrDecode is returned for malformed or out-of-group encodings.
var ErrDecode = errors.New("bgn: invalid element encoding")

// PublicKey is a seller's BGN public key with its precomputation.
type PublicKey struct {
	Bits     int
	N        *big.Int
	P        *big.Int // base field prime of the A1 curve
	ParamStr string
	Pairing  *pbc.Pairing
	G, H     *pbc.Element // G1: order N and order q1
	GT       *pbc.Element // e(g,g), order N
	Z2       *pbc.Element // e(g,g)^q1, order q2
	ID       [32]byte     // SHA-256 of the canonical encoding

	g1Len, gtLen, nLen int

	once                     sync.Once
	gPow, hPow, gtPow, z2Pow *pbc.Power

	bsgsMu sync.Mutex
	bsgs   map[int64]*BSGSTable
}

// SecretKey holds the factorisation of N.
type SecretKey struct {
	PK     *PublicKey
	Q1, Q2 *big.Int
}

// ---------------------------------------------------------------------
// C memory management. PBC elements are malloc'ed and freed by Go
// finalizers; the Go GC does not see that memory, so we trigger a
// collection after a fixed number of element allocations.

var allocs atomic.Int64

// GCEvery is the number of element allocations between forced collections.
var GCEvery int64 = 40000

func noteAlloc() {
	if allocs.Add(1)%GCEvery == 0 {
		go runtime.GC()
	}
}

// ---------------------------------------------------------------------
// Key generation.

// BlumPrime returns a random prime of the given size with p ≡ 3 (mod 4).
func BlumPrime(r io.Reader, bits int) (*big.Int, error) {
	for {
		p, err := rand.Prime(r, bits)
		if err != nil {
			return nil, err
		}
		if p.Bit(0) == 1 && p.Bit(1) == 1 {
			return p, nil
		}
	}
}

// KeyGen generates a key whose modulus has the given number of bits. The
// primes are Blum primes, as the key-validity proof (Π^mod) requires.
func KeyGen(bits int) (*SecretKey, error) {
	if bits < 128 || bits%2 != 0 {
		return nil, fmt.Errorf("bgn: unsupported modulus size %d", bits)
	}
	for {
		q1, err := BlumPrime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		q2, err := BlumPrime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		if q1.Cmp(q2) == 0 {
			continue
		}
		N := new(big.Int).Mul(q1, q2)
		if N.BitLen() != bits {
			continue
		}
		return KeyGenFromPrimes(q1, q2)
	}
}

// KeyGenFromPrimes builds a key from given primes. It is exported so that
// tests and attack injections can construct deliberately invalid keys.
func KeyGenFromPrimes(q1, q2 *big.Int) (*SecretKey, error) {
	N := new(big.Int).Mul(q1, q2)
	params := pbc.GenerateA1(N)
	pk, err := newPublicKeyFromParams(params.String())
	if err != nil {
		return nil, err
	}
	// g of order N, h of order q1.
	for {
		g := pk.Pairing.NewG1().Rand()
		if g.Is0() || pk.Pairing.NewG1().PowBig(g, q1).Is0() || pk.Pairing.NewG1().PowBig(g, q2).Is0() {
			continue
		}
		u := pk.Pairing.NewG1().Rand()
		h := pk.Pairing.NewG1().PowBig(u, q2)
		if h.Is0() {
			continue
		}
		gt := pk.Pairing.NewGT().Pair(g, g)
		if pk.Pairing.NewGT().PowBig(gt, q1).Is1() || pk.Pairing.NewGT().PowBig(gt, q2).Is1() {
			continue
		}
		pk.G, pk.H, pk.GT = g, h, gt
		pk.Z2 = pk.Pairing.NewGT().PowBig(gt, q1)
		break
	}
	pk.computeID()
	return &SecretKey{PK: pk, Q1: q1, Q2: q2}, nil
}

func newPublicKeyFromParams(paramStr string) (*PublicKey, error) {
	params, err := pbc.NewParamsFromString(paramStr)
	if err != nil {
		return nil, fmt.Errorf("bgn: bad params: %w", err)
	}
	pk := &PublicKey{ParamStr: paramStr, bsgs: map[int64]*BSGSTable{}}
	for _, line := range strings.Split(paramStr, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, ok := new(big.Int).SetString(f[1], 10)
		switch f[0] {
		case "p":
			if ok {
				pk.P = v
			}
		case "n":
			if ok {
				pk.N = v
			}
		}
	}
	if pk.P == nil || pk.N == nil {
		return nil, errors.New("bgn: params lack p or n")
	}
	pk.Pairing = params.NewPairing()
	pk.Bits = pk.N.BitLen()
	pk.g1Len = int(pk.Pairing.G1Length())
	pk.gtLen = int(pk.Pairing.GTLength())
	pk.nLen = (pk.N.BitLen() + 7) / 8
	return pk, nil
}

func (pk *PublicKey) computeID() {
	pk.ID = sha256.Sum256(pk.Marshal())
}

// precompute builds fixed-base tables for g, h, e(g,g) and Z2 once.
func (pk *PublicKey) precompute() {
	pk.once.Do(func() {
		pk.gPow = pk.G.PreparePower()
		pk.hPow = pk.H.PreparePower()
		pk.gtPow = pk.GT.PreparePower()
		pk.z2Pow = pk.Z2.PreparePower()
	})
}

// Precompute forces the fixed-base tables (setup cost).
func (pk *PublicKey) Precompute() { pk.precompute() }

// ---------------------------------------------------------------------
// Encoding.

// G1Len, GTLen and NLen are the fixed encoding sizes in bytes.
func (pk *PublicKey) G1Len() int { return pk.g1Len }
func (pk *PublicKey) GTLen() int { return pk.gtLen }
func (pk *PublicKey) NLen() int  { return pk.nLen }

// Marshal encodes the public key: params, g, h, Z2.
func (pk *PublicKey) Marshal() []byte {
	var b bytes.Buffer
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(pk.ParamStr)))
	b.Write(l[:])
	b.WriteString(pk.ParamStr)
	b.Write(pk.G.Bytes())
	b.Write(pk.H.Bytes())
	b.Write(pk.Z2.Bytes())
	return b.Bytes()
}

// UnmarshalPublicKey parses a public key and checks that its elements are
// valid group elements. It does not check key validity (see zk.KeyProof).
func UnmarshalPublicKey(b []byte) (*PublicKey, error) {
	if len(b) < 4 {
		return nil, ErrDecode
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n <= 0 || n > 1<<16 || len(b) < 4+n {
		return nil, ErrDecode
	}
	pk, err := newPublicKeyFromParams(string(b[4 : 4+n]))
	if err != nil {
		return nil, err
	}
	rest := b[4+n:]
	if len(rest) != 2*pk.g1Len+pk.gtLen {
		return nil, ErrDecode
	}
	if pk.G, err = pk.DecodeG1(rest[:pk.g1Len], MemberFull); err != nil {
		return nil, err
	}
	if pk.H, err = pk.DecodeG1(rest[pk.g1Len:2*pk.g1Len], MemberFull); err != nil {
		return nil, err
	}
	if pk.Z2, err = pk.DecodeGT(rest[2*pk.g1Len:], MemberFull); err != nil {
		return nil, err
	}
	pk.GT = pk.Pairing.NewGT().Pair(pk.G, pk.G)
	pk.computeID()
	return pk, nil
}

// EncodeG1 returns the fixed-length encoding of a G1 element.
func (pk *PublicKey) EncodeG1(e *pbc.Element) []byte { return e.Bytes() }

// EncodeGT returns the fixed-length encoding of a GT element.
func (pk *PublicKey) EncodeGT(e *pbc.Element) []byte { return e.Bytes() }

// DecodeG1 decodes a G1 element and applies the membership check.
func (pk *PublicKey) DecodeG1(b []byte, m Membership) (*pbc.Element, error) {
	if len(b) != pk.g1Len {
		return nil, ErrDecode
	}
	e := pk.NewG1()
	e.SetBytes(b)
	if m != MemberNone && e.Is0() {
		return nil, ErrDecode // off-curve encodings decode to the identity
	}
	if !bytes.Equal(e.Bytes(), b) {
		return nil, ErrDecode // non-canonical coordinates
	}
	if m == MemberFull && !pk.InSubgroup(e) {
		return nil, ErrDecode
	}
	return e, nil
}

// DecodeGT decodes a GT element and applies the membership check.
func (pk *PublicKey) DecodeGT(b []byte, m Membership) (*pbc.Element, error) {
	if len(b) != pk.gtLen {
		return nil, ErrDecode
	}
	e := pk.NewGT()
	e.SetBytes(b)
	if !bytes.Equal(e.Bytes(), b) {
		return nil, ErrDecode
	}
	if m != MemberNone && e.Is0() {
		return nil, ErrDecode
	}
	if m == MemberFull && !pk.Pairing.NewGT().PowBig(e, pk.N).Is1() {
		return nil, ErrDecode
	}
	return e, nil
}

// InSubgroup reports whether a G1 element lies in the order-N subgroup.
func (pk *PublicKey) InSubgroup(e *pbc.Element) bool {
	return pk.NewG1().PowBig(e, pk.N).Is0()
}

// ---------------------------------------------------------------------
// Group operations. G1 is written additively by PBC (Is0 is the identity),
// but we use multiplicative notation in names.

// NewG1 and NewGT allocate elements and account for C memory.
func (pk *PublicKey) NewG1() *pbc.Element { noteAlloc(); return pk.Pairing.NewG1() }
func (pk *PublicKey) NewGT() *pbc.Element { noteAlloc(); return pk.Pairing.NewGT() }

// Mod reduces x into [0, N).
func (pk *PublicKey) Mod(x *big.Int) *big.Int {
	if x.Sign() >= 0 && x.Cmp(pk.N) < 0 {
		return x
	}
	return new(big.Int).Mod(x, pk.N)
}

// ExpG returns g^x (fixed-base table).
func (pk *PublicKey) ExpG(x *big.Int) *pbc.Element {
	pk.precompute()
	return pk.NewG1().PowerBig(pk.gPow, pk.Mod(x))
}

// ExpH returns h^x (fixed-base table).
func (pk *PublicKey) ExpH(x *big.Int) *pbc.Element {
	pk.precompute()
	return pk.NewG1().PowerBig(pk.hPow, pk.Mod(x))
}

// ExpGT returns e(g,g)^x (fixed-base table).
func (pk *PublicKey) ExpGT(x *big.Int) *pbc.Element {
	pk.precompute()
	return pk.NewGT().PowerBig(pk.gtPow, pk.Mod(x))
}

// ExpZ2 returns Z2^x (fixed-base table).
func (pk *PublicKey) ExpZ2(x *big.Int) *pbc.Element {
	pk.precompute()
	return pk.NewGT().PowerBig(pk.z2Pow, pk.Mod(x))
}

// Exp returns b^x for a G1 or GT element b. Negative x is computed as
// (b^-1)^|x| so that short exponents stay short.
func (pk *PublicKey) Exp(b *pbc.Element, x *big.Int) *pbc.Element {
	out := pk.alloc(b)
	if x.Sign() < 0 {
		ax := new(big.Int).Neg(x)
		if ax.Cmp(pk.N) >= 0 {
			ax.Mod(ax, pk.N)
		}
		out.PowBig(b, ax)
		return out.Invert(out)
	}
	return out.PowBig(b, pk.Mod(x))
}

// Mul returns a*b; Div returns a/b; Inv returns a^-1.
func (pk *PublicKey) Mul(a, b *pbc.Element) *pbc.Element { return pk.alloc(a).Mul(a, b) }
func (pk *PublicKey) Div(a, b *pbc.Element) *pbc.Element { return pk.alloc(a).Div(a, b) }
func (pk *PublicKey) Inv(a *pbc.Element) *pbc.Element    { return pk.alloc(a).Invert(a) }

func (pk *PublicKey) alloc(like *pbc.Element) *pbc.Element {
	noteAlloc()
	return like.NewFieldElement()
}

// Enc returns g^x h^rho.
func (pk *PublicKey) Enc(x, rho *big.Int) *pbc.Element {
	return pk.Mul(pk.ExpG(x), pk.ExpH(rho))
}

// EncRand encrypts x with fresh randomness and returns the randomness.
func (pk *PublicKey) EncRand(x *big.Int) (*pbc.Element, *big.Int) {
	rho := pk.RandZN()
	return pk.Enc(x, rho), rho
}

// Pair returns e(a,b).
func (pk *PublicKey) Pair(a, b *pbc.Element) *pbc.Element {
	return pk.NewGT().Pair(a, b)
}

// PairProd returns e(a1,b1)·e(a2,b2) with a shared final exponentiation.
func (pk *PublicKey) PairProd(a1, b1, a2, b2 *pbc.Element) *pbc.Element {
	return pk.NewGT().ProdPair(a1, b1, a2, b2)
}

// RandZN returns a uniform element of [0, N).
func (pk *PublicKey) RandZN() *big.Int {
	x, err := rand.Int(rand.Reader, pk.N)
	if err != nil {
		panic(err)
	}
	return x
}

// Identity returns the G1 identity.
func (pk *PublicKey) Identity() *pbc.Element { return pk.NewG1().Set0() }

// ---------------------------------------------------------------------
// Decryption (tests and the ideal stubs).

// DecGT returns v in [0,bound] with Y^q1 = Z2^v.
func (sk *SecretKey) DecGT(Y *pbc.Element, bound int64, constTime bool) (int64, error) {
	t := sk.PK.BSGS(bound)
	v, _, ok := t.Solve(sk.PK.Exp(Y, sk.Q1), constTime)
	if !ok {
		return 0, errors.New("bgn: plaintext out of range")
	}
	return v, nil
}

// DecG1 decrypts a G1 ciphertext with a plaintext in [0,bound].
func (sk *SecretKey) DecG1(C *pbc.Element, bound int64) (int64, error) {
	return sk.DecGT(sk.PK.Pair(C, sk.PK.G), bound, false)
}

// ---------------------------------------------------------------------
// Attack-injection helpers.

// TamperZ2 replaces Z2 (violation A02) and resets the precomputation.
func (pk *PublicKey) TamperZ2(z *pbc.Element) {
	pk.Z2 = z
	pk.once = sync.Once{}
	pk.bsgsMu.Lock()
	pk.bsgs = map[int64]*BSGSTable{}
	pk.bsgsMu.Unlock()
	pk.computeID()
}

// RandomCurvePoint returns the encoding of a random point on the curve
// y^2 = x^3 + x that is, with overwhelming probability, outside the
// order-N subgroup (violation A06).
func (pk *PublicKey) RandomCurvePoint() []byte {
	p := pk.P
	n := pk.g1Len / 2
	e := new(big.Int).Add(p, big.NewInt(1))
	e.Rsh(e, 2)
	for {
		x, _ := rand.Int(rand.Reader, p)
		rhs := new(big.Int).Exp(x, big.NewInt(3), p)
		rhs.Add(rhs, x).Mod(rhs, p)
		y := new(big.Int).Exp(rhs, e, p)
		if new(big.Int).Exp(y, big.NewInt(2), p).Cmp(rhs) != 0 {
			continue
		}
		b := make([]byte, 2*n)
		x.FillBytes(b[:n])
		y.FillBytes(b[n:])
		el := pk.NewG1()
		el.SetBytes(b)
		if el.Is0() || pk.InSubgroup(el) {
			continue
		}
		return b
	}
}
