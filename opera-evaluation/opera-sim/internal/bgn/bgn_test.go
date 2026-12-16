package bgn

import (
	"math/big"
	"testing"
)

var testKey *SecretKey

func key(t testing.TB) *SecretKey {
	if testKey == nil {
		sk, err := KeyGen(256)
		if err != nil {
			t.Fatal(err)
		}
		testKey = sk
	}
	return testKey
}

func TestEncDecHomomorphic(t *testing.T) {
	sk := key(t)
	pk := sk.PK
	for _, x := range []int64{0, 1, 7, 999} {
		C, _ := pk.EncRand(big.NewInt(x))
		got, err := sk.DecG1(C, 1000)
		if err != nil || got != x {
			t.Fatalf("dec(%d) = %d, %v", x, got, err)
		}
	}
	// Additive and one multiplicative homomorphism.
	a, _ := pk.EncRand(big.NewInt(12))
	b, _ := pk.EncRand(big.NewInt(30))
	if v, _ := sk.DecG1(pk.Mul(a, b), 100); v != 42 {
		t.Fatalf("add: %d", v)
	}
	if v, _ := sk.DecG1(pk.Exp(a, big.NewInt(3)), 100); v != 36 {
		t.Fatalf("scalar: %d", v)
	}
	Y := pk.Pair(a, b)
	if v, err := sk.DecGT(Y, 1000, true); err != nil || v != 360 {
		t.Fatalf("mul: %d %v", v, err)
	}
	// Negative exponent.
	c := pk.Exp(a, big.NewInt(-1))
	if v, _ := sk.DecG1(pk.Mul(c, pk.ExpG(big.NewInt(20))), 100); v != 8 {
		t.Fatalf("neg: %d", v)
	}
}

func TestBSGSEarlyAndConstant(t *testing.T) {
	sk := key(t)
	pk := sk.PK
	tab := pk.BSGS(16064)
	for _, v := range []int64{0, 1, 126, 127, 128, 16063, 16064} {
		target := pk.ExpZ2(big.NewInt(v))
		for _, ct := range []bool{false, true} {
			got, steps, ok := tab.Solve(target, ct)
			if !ok || got != v {
				t.Fatalf("v=%d ct=%v got %d ok=%v", v, ct, got, ok)
			}
			if ct && steps != tab.G {
				t.Fatalf("constant-time took %d steps, want %d", steps, tab.G)
			}
		}
	}
	if _, _, ok := tab.Solve(pk.ExpZ2(big.NewInt(16065+tab.M*2)), false); ok {
		t.Fatal("out-of-range value accepted")
	}
}

func TestDecodeChecks(t *testing.T) {
	sk := key(t)
	pk := sk.PK
	C, _ := pk.EncRand(big.NewInt(5))
	enc := pk.EncodeG1(C)
	if _, err := pk.DecodeG1(enc, MemberFull); err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), enc...)
	bad[3] ^= 1
	if _, err := pk.DecodeG1(bad, MemberFull); err == nil {
		t.Fatal("tampered point accepted")
	}
	if _, err := pk.DecodeG1(enc[:len(enc)-1], MemberFull); err == nil {
		t.Fatal("short encoding accepted")
	}
	pk2, err := UnmarshalPublicKey(pk.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	if pk2.ID != pk.ID || string(pk2.GT.Bytes()) != string(pk.GT.Bytes()) {
		t.Fatal("public key round trip")
	}
}

func TestRandomCurvePointRejected(t *testing.T) {
	pk := key(t).PK
	b := pk.RandomCurvePoint()
	if _, err := pk.DecodeG1(b, MemberCurve); err != nil {
		t.Fatalf("curve point should pass the curve check: %v", err)
	}
	if _, err := pk.DecodeG1(b, MemberFull); err == nil {
		t.Fatal("point outside the subgroup accepted")
	}
}
