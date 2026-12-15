package zk

import (
	"fmt"
	"math/big"

	"github.com/gtank/ristretto255"

	"opera-sim/internal/codec"
	"opera-sim/internal/pedersen"
)

// ChiProof is the comparison evidence χ: for P = com_win · com_lose^-1 ·
// G^-t it proves knowledge of δ in [0, 2^w) and ρ with P = G^δ H^ρ, so the
// winner's committed value exceeds the loser's by at least t (t = 1 when
// the tie rule favours the loser's lower identifier).
type ChiProof struct {
	W  int
	Ch *big.Int
	D  []*ristretto255.Element
	C0 []*big.Int
	Z0 []*ristretto255.Scalar
	Z1 []*ristretto255.Scalar
	ZL *ristretto255.Scalar
}

func chiTranscript(P *ristretto255.Element, w int, ctx []byte) *Transcript {
	t := NewTranscript("OPERA/chi/v1")
	t.Bytes("ctx", ctx)
	t.U64("w", uint64(w))
	t.Bytes("P", P.Encode(nil))
	return t
}

func negMul(c *ristretto255.Scalar, p *ristretto255.Element) *ristretto255.Element {
	e := ristretto255.NewElement().ScalarMult(c, p)
	return e.Negate(e)
}

// ProveChi proves δ in [0, 2^w) for P = G^δ H^ρ.
func ProveChi(P *ristretto255.Element, delta *big.Int, rho *ristretto255.Scalar, w int, ctx []byte, o *Opts) *ChiProof {
	t := chiTranscript(P, w, ctx)
	bits := make([]int, w)
	for i := 0; i < w; i++ {
		bits[i] = int(delta.Bit(i))
	}
	s := make([]*ristretto255.Scalar, w)
	k := make([]*ristretto255.Scalar, w)
	cs := make([]*big.Int, w)
	zs := make([]*ristretto255.Scalar, w)
	D := make([]*ristretto255.Element, w)
	T0 := make([]*ristretto255.Element, w)
	T1 := make([]*ristretto255.Element, w)
	o.do(w, func(i int) {
		s[i] = pedersen.RandScalar()
		D[i] = pedersen.Commit(pedersen.ScalarInt(int64(bits[i])), s[i])
		k[i] = pedersen.RandScalar()
		cs[i] = randBits(Kappa)
		zs[i] = pedersen.RandScalar()
		real := pedersen.MulH(k[i])
		var stmt *ristretto255.Element // simulated branch statement
		if bits[i] == 0 {
			stmt = ristretto255.NewElement().Subtract(D[i], pedersen.G)
		} else {
			stmt = D[i]
		}
		sim := pedersen.MulH(zs[i])
		sim.Add(sim, negMul(pedersen.Scalar(cs[i]), stmt))
		if bits[i] == 0 {
			T0[i], T1[i] = real, sim
		} else {
			T0[i], T1[i] = sim, real
		}
	})
	rhoL := ristretto255.NewScalar().Set(rho)
	pow := big.NewInt(1)
	for i := 0; i < w; i++ {
		rhoL.Subtract(rhoL, ristretto255.NewScalar().Multiply(pedersen.Scalar(pow), s[i]))
		pow.Lsh(pow, 1)
	}
	kL := pedersen.RandScalar()
	for i := 0; i < w; i++ {
		t.Bytes(fmt.Sprintf("D%d", i), D[i].Encode(nil))
		t.Bytes(fmt.Sprintf("T0_%d", i), T0[i].Encode(nil))
		t.Bytes(fmt.Sprintf("T1_%d", i), T1[i].Encode(nil))
	}
	t.Bytes("TL", pedersen.MulH(kL).Encode(nil))
	c := t.Challenge("chi")
	pf := &ChiProof{W: w, Ch: c, D: D, C0: make([]*big.Int, w), Z0: make([]*ristretto255.Scalar, w), Z1: make([]*ristretto255.Scalar, w)}
	for i := 0; i < w; i++ {
		cb := xorC(c, cs[i])
		zb := ristretto255.NewScalar().Multiply(pedersen.Scalar(cb), s[i])
		zb.Add(zb, k[i])
		if bits[i] == 0 {
			pf.C0[i], pf.Z0[i], pf.Z1[i] = cb, zb, zs[i]
		} else {
			pf.C0[i], pf.Z0[i], pf.Z1[i] = cs[i], zs[i], zb
		}
	}
	pf.ZL = ristretto255.NewScalar().Multiply(pedersen.Scalar(c), rhoL)
	pf.ZL.Add(pf.ZL, kL)
	return pf
}

// VerifyChi checks χ for P and width w.
func VerifyChi(P *ristretto255.Element, w int, ctx []byte, pf *ChiProof, o *Opts) error {
	if pf.W != w || len(pf.D) != w || len(pf.C0) != w || len(pf.Z0) != w || len(pf.Z1) != w || pf.ZL == nil {
		return fail("chi: shape")
	}
	t := chiTranscript(P, w, ctx)
	c := pf.Ch
	T0 := make([]*ristretto255.Element, w)
	T1 := make([]*ristretto255.Element, w)
	o.do(w, func(i int) {
		c0 := pf.C0[i]
		c1 := xorC(c, c0)
		T0[i] = pedersen.MulH(pf.Z0[i])
		T0[i].Add(T0[i], negMul(pedersen.Scalar(c0), pf.D[i]))
		stmt := ristretto255.NewElement().Subtract(pf.D[i], pedersen.G)
		T1[i] = pedersen.MulH(pf.Z1[i])
		T1[i].Add(T1[i], negMul(pedersen.Scalar(c1), stmt))
	})
	XL := ristretto255.NewElement().Set(P)
	pow := big.NewInt(1)
	for i := 0; i < w; i++ {
		XL.Subtract(XL, ristretto255.NewElement().ScalarMult(pedersen.Scalar(pow), pf.D[i]))
		pow.Lsh(pow, 1)
	}
	TL := pedersen.MulH(pf.ZL)
	TL.Add(TL, negMul(pedersen.Scalar(c), XL))
	for i := 0; i < w; i++ {
		t.Bytes(fmt.Sprintf("D%d", i), pf.D[i].Encode(nil))
		t.Bytes(fmt.Sprintf("T0_%d", i), T0[i].Encode(nil))
		t.Bytes(fmt.Sprintf("T1_%d", i), T1[i].Encode(nil))
	}
	t.Bytes("TL", TL.Encode(nil))
	if t.Challenge("chi").Cmp(c) != 0 {
		return fail("chi: challenge")
	}
	return nil
}

// ChiSize is the encoded size of χ for width w.
func ChiSize(w int) int {
	return CLen + w*(pedersen.PointLen+CLen+2*pedersen.ScalarLen) + pedersen.ScalarLen
}

// Encode writes χ.
func (pf *ChiProof) Encode(w *codec.Writer) {
	writeC(w, pf.Ch)
	for i := 0; i < pf.W; i++ {
		w.Raw(pf.D[i].Encode(nil))
		writeC(w, pf.C0[i])
		w.Raw(pf.Z0[i].Encode(nil))
		w.Raw(pf.Z1[i].Encode(nil))
	}
	w.Raw(pf.ZL.Encode(nil))
}

// DecodeChi parses χ of width w.
func DecodeChi(r *codec.Reader, w int) *ChiProof {
	pf := &ChiProof{W: w, Ch: readC(r), D: make([]*ristretto255.Element, w), C0: make([]*big.Int, w), Z0: make([]*ristretto255.Scalar, w), Z1: make([]*ristretto255.Scalar, w)}
	var err error
	for i := 0; i < w && r.Err == nil; i++ {
		if pf.D[i], err = pedersen.DecodePoint(r.Raw(pedersen.PointLen)); err != nil {
			r.Fail(err)
			break
		}
		pf.C0[i] = readC(r)
		if pf.Z0[i], err = pedersen.DecodeScalar(r.Raw(pedersen.ScalarLen)); err != nil {
			r.Fail(err)
			break
		}
		if pf.Z1[i], err = pedersen.DecodeScalar(r.Raw(pedersen.ScalarLen)); err != nil {
			r.Fail(err)
			break
		}
	}
	if r.Err == nil {
		if pf.ZL, err = pedersen.DecodeScalar(r.Raw(pedersen.ScalarLen)); err != nil {
			r.Fail(err)
		}
	}
	if r.Err != nil {
		return nil
	}
	return pf
}

// ChiStatement returns P = com_win - com_lose - t·G.
func ChiStatement(comWin, comLose *ristretto255.Element, t int64) *ristretto255.Element {
	P := ristretto255.NewElement().Subtract(comWin, comLose)
	return P.Subtract(P, ristretto255.NewElement().ScalarMult(pedersen.ScalarInt(t), pedersen.G))
}
