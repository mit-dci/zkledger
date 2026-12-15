package zk

import (
	"math/big"

	"github.com/Nik-U/pbc"
	"github.com/gtank/ristretto255"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/pedersen"
)

// InputProof is π_in: the seller knows q (= q1) and an opening (v, ω) of
// com = G^v H^ω such that Z2 = e(g,g)^q and Y^q = Z2^v. That is, the
// committed value is the bounded decryption of the round value Y. In V3
// the same proof is used with Y = e(C_score, g).
type InputProof struct {
	Ch     *big.Int
	ZQ     *big.Int // mod N
	ZV     *big.Int // integer
	ZOmega *ristretto255.Scalar
}

func inTranscript(pk *bgn.PublicKey, Y *pbc.Element, com *ristretto255.Element, vBound int64, ctx []byte) *Transcript {
	t := NewTranscript("OPERA/pi_in/v1")
	t.Bytes("ctx", ctx)
	t.Bytes("pk", pk.ID[:])
	t.U64("vbound", uint64(vBound))
	t.Bytes("Y", pk.EncodeGT(Y))
	t.Bytes("com", com.Encode(nil))
	return t
}

func inBits(vBound int64) int { return IntRespBits(bitLen(vBound)) }

// ProveInput proves π_in.
func ProveInput(sk *bgn.SecretKey, Y *pbc.Element, com *ristretto255.Element, v int64, omega *ristretto255.Scalar, vBound int64, ctx []byte) *InputProof {
	pk := sk.PK
	t := inTranscript(pk, Y, com, vBound, ctx)
	kq := pk.RandZN()
	kv := randBits(inBits(vBound) - 1)
	ko := pedersen.RandScalar()
	Tq := pk.ExpGT(kq)
	T1 := pk.Mul(pk.Exp(Y, kq), pk.Inv(pk.ExpZ2(kv)))
	T2 := pedersen.Commit(pedersen.Scalar(kv), ko)
	t.Bytes("Tq", pk.EncodeGT(Tq))
	t.Bytes("T1", pk.EncodeGT(T1))
	t.Bytes("T2", T2.Encode(nil))
	c := t.Challenge("in")
	zq := new(big.Int).Mul(c, sk.Q1)
	zq.Add(zq, kq).Mod(zq, pk.N)
	zv := new(big.Int).Mul(c, big.NewInt(v))
	zv.Add(zv, kv)
	if zv.Sign() < 0 { // only reachable for a forged negative v
		zv.SetInt64(0)
	}
	zo := ristretto255.NewScalar().Multiply(pedersen.Scalar(c), omega)
	zo.Add(zo, ko)
	return &InputProof{Ch: c, ZQ: zq, ZV: zv, ZOmega: zo}
}

// VerifyInput checks π_in. Y must have been recomputed by the verifier
// from the public round messages.
func VerifyInput(pk *bgn.PublicKey, Y *pbc.Element, com *ristretto255.Element, vBound int64, ctx []byte, pf *InputProof) error {
	if pf.ZV.Sign() < 0 || pf.ZV.BitLen() > inBits(vBound) {
		return fail("in: response range")
	}
	t := inTranscript(pk, Y, com, vBound, ctx)
	c := pf.Ch
	Tq := pk.Mul(pk.ExpGT(pf.ZQ), pk.Inv(pk.ExpZ2(c)))
	T1 := pk.Mul(pk.Exp(Y, pf.ZQ), pk.Inv(pk.ExpZ2(pf.ZV)))
	cs := pedersen.Scalar(c)
	T2 := pedersen.Commit(pedersen.Scalar(pf.ZV), pf.ZOmega)
	T2.Subtract(T2, ristretto255.NewElement().ScalarMult(cs, com))
	t.Bytes("Tq", pk.EncodeGT(Tq))
	t.Bytes("T1", pk.EncodeGT(T1))
	t.Bytes("T2", T2.Encode(nil))
	if t.Challenge("in").Cmp(c) != 0 {
		return fail("in: challenge")
	}
	return nil
}

// Encode writes π_in.
func (pf *InputProof) Encode(w *codec.Writer, pk *bgn.PublicKey, vBound int64) {
	writeC(w, pf.Ch)
	writeZN(w, pk, pf.ZQ)
	w.Fixed(pf.ZV, codec.Bytes(inBits(vBound)))
	w.Raw(pf.ZOmega.Encode(nil))
}

// DecodeInputProof parses π_in.
func DecodeInputProof(r *codec.Reader, pk *bgn.PublicKey, vBound int64) *InputProof {
	pf := &InputProof{Ch: readC(r), ZQ: readZN(r, pk), ZV: r.Fixed(codec.Bytes(inBits(vBound)))}
	b := r.Raw(pedersen.ScalarLen)
	if r.Err != nil {
		return nil
	}
	s, err := pedersen.DecodeScalar(b)
	if err != nil {
		r.Fail(err)
		return nil
	}
	pf.ZOmega = s
	return pf
}

// InputProofSize is the encoded size of π_in.
func InputProofSize(pk *bgn.PublicKey, vBound int64) int {
	return CLen + pk.NLen() + codec.Bytes(inBits(vBound)) + pedersen.ScalarLen
}

// RoundValue computes Y_i = e(A_i, C_i·B_{j→i}) · e(E_i, F_{j→i}) under
// seller i's key (V2). Both the seller and the comparator compute it.
func RoundValue(pk *bgn.PublicKey, own *Token, xk *CrossKey) *pbc.Element {
	return pk.PairProd(own.A, pk.Mul(own.C, xk.B), own.E, xk.F)
}

// ScoreValue computes Y = e(C_score, g) (V3).
func ScoreValue(pk *bgn.PublicKey, cScore *pbc.Element) *pbc.Element {
	return pk.Pair(cScore, pk.G)
}
