package zk

import (
	"errors"
	"math/big"
	"testing"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/pedersen"
)

var keys []*bgn.SecretKey

func testKeys(t testing.TB, n int) []*bgn.SecretKey {
	for len(keys) < n {
		sk, err := bgn.KeyGen(256)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, sk)
	}
	return keys[:n]
}

func mustFail(t *testing.T, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: forged statement accepted", what)
	}
	if !errors.Is(err, ErrVerify) && !errors.Is(err, bgn.ErrDecode) && !errors.Is(err, codec.ErrShort) {
		t.Fatalf("%s: unexpected error type %v", what, err)
	}
}

func TestRangeCoefs(t *testing.T) {
	for M := int64(0); M < 300; M++ {
		coef := RangeCoefs(M)
		reach := map[int64]bool{}
		n := len(coef)
		for mask := 0; mask < 1<<uint(n); mask++ {
			s := int64(0)
			for i := 0; i < n; i++ {
				if mask>>uint(i)&1 == 1 {
					s += coef[i]
				}
			}
			reach[s] = true
		}
		for x := int64(0); x <= M; x++ {
			if !reach[x] {
				t.Fatalf("M=%d: %d unreachable", M, x)
			}
			b := decompose(x, M)
			s := int64(0)
			for i := range b {
				s += b[i] * coef[i]
			}
			if s != x {
				t.Fatalf("M=%d x=%d decomposes to %d", M, x, s)
			}
		}
		for x := range reach {
			if x > M {
				t.Fatalf("M=%d: value %d above bound reachable", M, x)
			}
		}
	}
}

func TestOfferProof(t *testing.T) {
	sk := testKeys(t, 1)[0]
	pk := sk.PK
	pol := &OfferPolicy{W: []int64{3, 1, 2}, M: []int64{10, 7, 0}, Br: 40}
	ctx := []byte("sid|req|seller")
	x := []int64{10, 3, 0}
	C, _, pf := ProveOffer(pk, pol, x, ctx, nil)
	if err := VerifyOffer(pk, pol, C, ctx, pf, nil); err != nil {
		t.Fatal(err)
	}
	// Encoding round trip with exact size.
	var w codec.Writer
	pf.Encode(&w, pk)
	if len(w.B) != OfferProofSize(pk, pol) {
		t.Fatalf("size %d != %d", len(w.B), OfferProofSize(pk, pol))
	}
	r := codec.NewReader(w.B)
	pf2 := DecodeOfferProof(r, pk, pol, nil)
	if err := r.Done(); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOffer(pk, pol, C, ctx, pf2, nil); err != nil {
		t.Fatal(err)
	}
	mustFail(t, VerifyOffer(pk, pol, C, []byte("other session"), pf, nil), "context")
	C2 := append(C[:0:0], C...)
	C2[1] = pk.Mul(C2[1], pk.G)
	mustFail(t, VerifyOffer(pk, pol, C2, ctx, pf, nil), "altered ciphertext")
	// Attribute out of range (x_0 = M_0 + 1).
	bad := []int64{11, 3, 0}
	C3, _, pf3 := ProveOffer(pk, pol, bad, ctx, nil)
	mustFail(t, VerifyOffer(pk, pol, C3, ctx, pf3, nil), "attribute out of range")
	// Score above bound with in-range attributes.
	pol2 := &OfferPolicy{W: []int64{3, 1, 2}, M: []int64{10, 7, 0}, Br: 30}
	C4, _, pf4 := ProveOffer(pk, pol2, x, ctx, nil)
	mustFail(t, VerifyOffer(pk, pol2, C4, ctx, pf4, nil), "score above bound")
}

func TestTokenCrossKeyInput(t *testing.T) {
	ks := testKeys(t, 2)
	ski, skj := ks[0], ks[1]
	pki, pkj := ski.PK, skj.PK
	const amax, emax = 8, 8
	ctx := []byte("ctx|round")
	Si, Sj := int64(700), int64(650)
	cSi, _ := pki.EncRand(big.NewInt(Si))
	cSj, _ := pkj.EncRand(big.NewInt(Sj))
	ai, bi := int64(3), int64(5)
	aj, bj := int64(8), int64(0)
	tki, si := MakeToken(pki, cSi, ai, bi)
	tkj, sj := MakeToken(pkj, cSj, aj, bj)
	pti := ProveToken(pki, cSi, tki, si, amax, emax, ctx, nil)
	if err := VerifyToken(pki, cSi, tki, amax, emax, ctx, pti, nil); err != nil {
		t.Fatal(err)
	}
	cOther, _ := pki.EncRand(big.NewInt(Si + 1))
	mustFail(t, VerifyToken(pki, cOther, tki, amax, emax, ctx, pti, nil), "token vs other score")
	// α out of range.
	tkBad, sBad := MakeToken(pki, cSi, 0, bi)
	mustFail(t, VerifyToken(pki, cSi, tkBad, amax, emax, ctx, ProveToken(pki, cSi, tkBad, sBad, amax, emax, ctx, nil), nil), "alpha=0")
	tkBad, sBad = MakeToken(pki, cSi, ai, emax+1)
	mustFail(t, VerifyToken(pki, cSi, tkBad, amax, emax, ctx, ProveToken(pki, cSi, tkBad, sBad, amax, emax, ctx, nil), nil), "beta>Emax")

	// Cross-key messages in both directions.
	xji, sxji := MakeCrossKey(pki, sj.Alpha, sj.Beta) // j -> i
	pxji := ProveCrossKey(pkj, pki, tkj, sj, xji, sxji, amax, emax, ctx, nil)
	if err := VerifyCrossKey(pkj, pki, tkj, xji, amax, emax, ctx, pxji, nil); err != nil {
		t.Fatal(err)
	}
	xij, sxij := MakeCrossKey(pkj, si.Alpha, si.Beta) // i -> j
	pxij := ProveCrossKey(pki, pkj, tki, si, xij, sxij, amax, emax, ctx, nil)
	if err := VerifyCrossKey(pki, pkj, tki, xij, amax, emax, ctx, pxij, nil); err != nil {
		t.Fatal(err)
	}
	xBad, sxBad := MakeCrossKey(pki, big.NewInt(aj+1), sj.Beta)
	mustFail(t, VerifyCrossKey(pkj, pki, tkj, xBad, amax, emax, ctx, ProveCrossKey(pkj, pki, tkj, sj, xBad, sxBad, amax, emax, ctx, nil), nil), "inconsistent cross-key")
	var w codec.Writer
	pxji.Encode(&w, pkj, pki, amax, emax)
	pxji2 := DecodeCrossKeyProof(codec.NewReader(w.B), pkj, pki, amax, emax)
	if err := VerifyCrossKey(pkj, pki, tkj, xji, amax, emax, ctx, pxji2, nil); err != nil {
		t.Fatal(err)
	}

	// Round values: v = μS + η with μ = α_i+α_j, η = β_iβ_j.
	Yi := RoundValue(pki, tki, xji)
	Yj := RoundValue(pkj, tkj, xij)
	mu, eta := ai+aj, bi*bj
	bound := 2*amax*int64(1000) + emax*emax
	vi, err := ski.DecGT(Yi, bound, true)
	if err != nil || vi != mu*Si+eta {
		t.Fatalf("v_i = %d (%v), want %d", vi, err, mu*Si+eta)
	}
	vj, err := skj.DecGT(Yj, bound, false)
	if err != nil || vj != mu*Sj+eta {
		t.Fatalf("v_j = %d (%v), want %d", vj, err, mu*Sj+eta)
	}

	// Input binding.
	om := pedersen.RandScalar()
	com := pedersen.CommitInt(vi, om)
	pin := ProveInput(ski, Yi, com, vi, om, bound, ctx)
	if err := VerifyInput(pki, Yi, com, bound, ctx, pin); err != nil {
		t.Fatal(err)
	}
	var w2 codec.Writer
	pin.Encode(&w2, pki, bound)
	if len(w2.B) != InputProofSize(pki, bound) {
		t.Fatal("input proof size")
	}
	com2 := pedersen.CommitInt(vi+1, om)
	mustFail(t, VerifyInput(pki, Yi, com2, bound, ctx, ProveInput(ski, Yi, com2, vi+1, om, bound, ctx)), "false input")
	mustFail(t, VerifyInput(pki, pki.Mul(Yi, pki.GT), com, bound, ctx, pin), "wrong Y")

	// Comparison evidence.
	omj := pedersen.RandScalar()
	comj := pedersen.CommitInt(vj, omj)
	P := ChiStatement(com, comj, 0)
	rho := pedersen.RandScalar().Subtract(om, omj)
	chi := ProveChi(P, big.NewInt(vi-vj), rho, 16, ctx, nil)
	if err := VerifyChi(P, 16, ctx, chi, nil); err != nil {
		t.Fatal(err)
	}
	var w3 codec.Writer
	chi.Encode(&w3)
	if len(w3.B) != ChiSize(16) {
		t.Fatal("chi size")
	}
	chi2 := DecodeChi(codec.NewReader(w3.B), 16)
	if err := VerifyChi(P, 16, ctx, chi2, nil); err != nil {
		t.Fatal(err)
	}
	// Claiming the loser won: δ is negative mod ℓ.
	Pbad := ChiStatement(comj, com, 0)
	rhoBad := pedersen.RandScalar().Subtract(omj, om)
	mustFail(t, VerifyChi(Pbad, 16, ctx, ProveChi(Pbad, big.NewInt(vj-vi), rhoBad, 16, ctx, nil), nil), "false winner")
}

func TestKeyProof(t *testing.T) {
	sk := testKeys(t, 1)[0]
	ctx := []byte("setup")
	pf := ProveKey(sk, ctx, nil)
	if err := VerifyKey(sk.PK, ctx, pf, nil); err != nil {
		t.Fatal(err)
	}
	var w codec.Writer
	pf.Encode(&w, sk.PK)
	if len(w.B) != KeyProofSize(sk.PK) {
		t.Fatal("key proof size")
	}
	pf2 := DecodeKeyProof(codec.NewReader(w.B), sk.PK)
	if err := VerifyKey(sk.PK, ctx, pf2, nil); err != nil {
		t.Fatal(err)
	}
	// Non-Blum prime q1 = 1 mod 4.
	var q1 *big.Int
	for {
		p, _ := bgn.BlumPrime(randReader{}, 128)
		_ = p
		c := randBits(128)
		c.SetBit(c, 127, 1)
		c.SetBit(c, 0, 1)
		c.SetBit(c, 1, 0)
		if c.ProbablyPrime(20) {
			q1 = c
			break
		}
	}
	q2, _ := bgn.BlumPrime(randReader{}, 128)
	bad, err := bgn.KeyGenFromPrimes(q1, q2)
	if err != nil {
		t.Fatal(err)
	}
	mustFail(t, VerifyKey(bad.PK, ctx, ProveKey(bad, ctx, nil), nil), "non-Blum modulus")
}

type randReader struct{}

func (randReader) Read(p []byte) (int, error) {
	b := randBits(len(p) * 8).FillBytes(make([]byte, len(p)))
	copy(p, b)
	return len(p), nil
}
