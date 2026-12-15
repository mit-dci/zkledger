package zk

import (
	"fmt"
	"math/big"
	"sync"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
)

// ModIterations is m of Π^mod (CGGMP21, Fig. 16); 80 gives 2^-80 soundness.
const ModIterations = 80

// SmallFactorBound Q of the public no-small-factor check gcd(N, ∏_{p≤Q} p) = 1.
const SmallFactorBound = 1 << 16

// KeyProof shows that a registered BGN key is well formed:
//   - Π^mod: N is a Paillier–Blum modulus (product of two Blum primes);
//   - PoK: the seller knows q with Z2 = e(g,g)^q and h^q = 1, so h lies in
//     a proper subgroup and Z2 is the matching extraction base;
//   - public checks: PBC params match N, no prime factor below Q, Z2 ≠ 1.
type KeyProof struct {
	W  *big.Int
	X  []*big.Int
	Z  []*big.Int
	A  []uint8 // bit 0: a_i, bit 1: b_i
	Ch *big.Int
	ZQ *big.Int
}

func keyTranscript(pk *bgn.PublicKey, ctx []byte) *Transcript {
	t := NewTranscript("OPERA/keyproof/v1")
	t.Bytes("ctx", ctx)
	t.Bytes("pk", pk.ID[:])
	return t
}

func modChallenges(t *Transcript, N, w *big.Int, m int) []*big.Int {
	t.Int("w", w)
	n := (N.BitLen()+7)/8 + 16
	ys := make([]*big.Int, m)
	for i := 0; i < m; i++ {
		y := new(big.Int).SetBytes(t.Expand(fmt.Sprintf("y%d", i), n))
		y.Mod(y, N)
		if y.Sign() == 0 {
			y.SetInt64(1)
		}
		ys[i] = y
	}
	return ys
}

// fourthRoot returns a 4th root of y modulo a Blum prime p, if y is a QR.
func fourthRoot(y, p *big.Int) (*big.Int, bool) {
	e := new(big.Int).Add(p, big.NewInt(1))
	e.Rsh(e, 2) // (p+1)/4
	r := new(big.Int).Exp(y, e, p)
	r.Exp(r, e, p)
	chk := new(big.Int).Exp(r, big.NewInt(4), p)
	return r, chk.Cmp(new(big.Int).Mod(y, p)) == 0
}

func crt(a, p, b, q *big.Int) *big.Int {
	// x = a mod p, x = b mod q.
	N := new(big.Int).Mul(p, q)
	qinv := new(big.Int).ModInverse(q, p)
	x := new(big.Int).Sub(a, b)
	x.Mul(x, qinv).Mod(x, p)
	x.Mul(x, q).Add(x, b)
	return x.Mod(x, N)
}

// ProveKey produces the key-validity proof. For an invalid key (attack
// A01/A02) the proof is produced anyway and fails verification.
func ProveKey(sk *bgn.SecretKey, ctx []byte, o *Opts) *KeyProof {
	pk := sk.PK
	N := pk.N
	p, q := sk.Q1, sk.Q2
	t := keyTranscript(pk, ctx)
	var w *big.Int
	for {
		w = randBelow(N)
		if big.Jacobi(w, N) == -1 {
			break
		}
	}
	ys := modChallenges(t, N, w, ModIterations)
	phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
	nInv := new(big.Int).ModInverse(N, phi)
	if nInv == nil {
		nInv = big.NewInt(1)
	}
	pf := &KeyProof{W: w, X: make([]*big.Int, ModIterations), Z: make([]*big.Int, ModIterations), A: make([]uint8, ModIterations)}
	minus1 := new(big.Int).Sub(N, big.NewInt(1))
	o.do(ModIterations, func(i int) {
		y := ys[i]
		pf.Z[i] = new(big.Int).Exp(y, nInv, N)
		pf.X[i] = big.NewInt(1)
		for ab := uint8(0); ab < 4; ab++ {
			yy := new(big.Int).Set(y)
			if ab&1 == 1 {
				yy.Mul(yy, minus1).Mod(yy, N)
			}
			if ab&2 == 2 {
				yy.Mul(yy, w).Mod(yy, N)
			}
			rp, okp := fourthRoot(yy, p)
			rq, okq := fourthRoot(yy, q)
			if okp && okq {
				pf.X[i] = crt(rp, p, rq, q)
				pf.A[i] = ab
				break
			}
		}
	})
	for i := 0; i < ModIterations; i++ {
		t.Int("x", pf.X[i])
		t.Int("z", pf.Z[i])
		t.U64("a", uint64(pf.A[i]))
	}
	// PoK of q with Z2 = gT^q and h^q = 1.
	kq := pk.RandZN()
	t.Bytes("Ta", pk.EncodeGT(pk.ExpGT(kq)))
	t.Bytes("Tb", pk.EncodeG1(pk.ExpH(kq)))
	pf.Ch = t.Challenge("key")
	z := new(big.Int).Mul(pf.Ch, sk.Q1)
	pf.ZQ = z.Add(z, kq).Mod(z, N)
	return pf
}

var (
	smallOnce sync.Once
	smallProd *big.Int
)

// SmallPrimeProduct returns ∏_{p ≤ Q} p.
func SmallPrimeProduct() *big.Int {
	smallOnce.Do(func() {
		sieve := make([]bool, SmallFactorBound+1)
		smallProd = big.NewInt(1)
		for i := 2; i <= SmallFactorBound; i++ {
			if sieve[i] {
				continue
			}
			smallProd.Mul(smallProd, big.NewInt(int64(i)))
			for j := i * i; j <= SmallFactorBound; j += i {
				sieve[j] = true
			}
		}
	})
	return smallProd
}

// CheckParams performs the public checks on a registered key.
func CheckParams(pk *bgn.PublicKey) error {
	N := pk.N
	if N.Bit(0) == 0 || N.ProbablyPrime(20) {
		return fail("key: N even or prime")
	}
	if new(big.Int).GCD(nil, nil, N, SmallPrimeProduct()).Cmp(big.NewInt(1)) != 0 {
		return fail("key: small factor")
	}
	if !pk.P.ProbablyPrime(20) {
		return fail("key: field prime")
	}
	pp1 := new(big.Int).Add(pk.P, big.NewInt(1))
	if new(big.Int).Mod(pp1, N).Sign() != 0 {
		return fail("key: curve order")
	}
	if pk.Z2.Is1() || pk.H.Is0() {
		return fail("key: trivial element")
	}
	return nil
}

// VerifyKey checks the key-validity proof and the public checks.
func VerifyKey(pk *bgn.PublicKey, ctx []byte, pf *KeyProof, o *Opts) error {
	if err := CheckParams(pk); err != nil {
		return err
	}
	N := pk.N
	if len(pf.X) != ModIterations || len(pf.Z) != ModIterations || len(pf.A) != ModIterations {
		return fail("key: shape")
	}
	if big.Jacobi(pf.W, N) != -1 {
		return fail("key: jacobi(w)")
	}
	t := keyTranscript(pk, ctx)
	ys := modChallenges(t, N, pf.W, ModIterations)
	minus1 := new(big.Int).Sub(N, big.NewInt(1))
	ok := make([]bool, ModIterations)
	o.do(ModIterations, func(i int) {
		y := ys[i]
		if new(big.Int).Exp(pf.Z[i], N, N).Cmp(y) != 0 {
			return
		}
		yy := new(big.Int).Set(y)
		if pf.A[i]&1 == 1 {
			yy.Mul(yy, minus1).Mod(yy, N)
		}
		if pf.A[i]&2 == 2 {
			yy.Mul(yy, pf.W).Mod(yy, N)
		}
		ok[i] = new(big.Int).Exp(pf.X[i], big.NewInt(4), N).Cmp(yy) == 0
	})
	for i := range ok {
		if !ok[i] {
			return fail("key: pi_mod")
		}
	}
	for i := 0; i < ModIterations; i++ {
		t.Int("x", pf.X[i])
		t.Int("z", pf.Z[i])
		t.U64("a", uint64(pf.A[i]))
	}
	Ta := pk.Mul(pk.ExpGT(pf.ZQ), pk.Inv(pk.Exp(pk.Z2, pf.Ch)))
	Tb := pk.ExpH(pf.ZQ) // h^q = 1
	t.Bytes("Ta", pk.EncodeGT(Ta))
	t.Bytes("Tb", pk.EncodeG1(Tb))
	if t.Challenge("key").Cmp(pf.Ch) != 0 {
		return fail("key: pok")
	}
	return nil
}

// Encode writes the key proof.
func (pf *KeyProof) Encode(w *codec.Writer, pk *bgn.PublicKey) {
	n := pk.NLen()
	w.Fixed(pf.W, n)
	for i := 0; i < ModIterations; i++ {
		w.Fixed(pf.X[i], n)
		w.Fixed(pf.Z[i], n)
		w.U8(pf.A[i])
	}
	writeC(w, pf.Ch)
	writeZN(w, pk, pf.ZQ)
}

// DecodeKeyProof parses a key proof.
func DecodeKeyProof(r *codec.Reader, pk *bgn.PublicKey) *KeyProof {
	n := pk.NLen()
	pf := &KeyProof{W: r.FixedBelow(n, pk.N), X: make([]*big.Int, ModIterations), Z: make([]*big.Int, ModIterations), A: make([]uint8, ModIterations)}
	for i := 0; i < ModIterations; i++ {
		pf.X[i] = r.FixedBelow(n, pk.N)
		pf.Z[i] = r.FixedBelow(n, pk.N)
		pf.A[i] = r.U8()
		if pf.A[i] > 3 {
			r.Fail(codec.ErrTooLarge)
		}
	}
	pf.Ch = readC(r)
	pf.ZQ = readZN(r, pk)
	if r.Err != nil {
		return nil
	}
	return pf
}

// KeyProofSize is the encoded size.
func KeyProofSize(pk *bgn.PublicKey) int {
	return pk.NLen() + ModIterations*(2*pk.NLen()+1) + CLen + pk.NLen()
}
