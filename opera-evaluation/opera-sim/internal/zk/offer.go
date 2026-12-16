package zk

import (
	"fmt"
	"math/big"

	"github.com/Nik-U/pbc"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
)

// OfferPolicy is the public part of the buyer's policy that π_off uses.
type OfferPolicy struct {
	W  []int64 // integer weights W_j > 0
	M  []int64 // attribute bounds: x_j in [0, M_j]
	Br int64   // score bound: S = sum W_j x_j <= Br
}

// ScoreCipher returns C_score = prod C_j^{W_j}.
func ScoreCipher(pk *bgn.PublicKey, W []int64, C []*pbc.Element) *pbc.Element {
	acc := pk.Identity()
	for j := range C {
		acc = pk.Mul(acc, pk.Exp(C[j], big.NewInt(W[j])))
	}
	return acc
}

// OfferProof is π_off: every attribute ciphertext encrypts a value in
// [0, M_j], and the weighted score is in [0, B_r]. One Fiat–Shamir
// challenge covers all sub-proofs.
type OfferProof struct {
	C     *big.Int
	Attr  []*RangeProof
	Score *RangeProof
}

// ProveOffer encrypts x and proves the offer statement. ctx binds the
// session, request, seller and policy digest.
func ProveOffer(pk *bgn.PublicKey, pol *OfferPolicy, x []int64, ctx []byte, o *Opts) ([]*pbc.Element, []*big.Int, *OfferProof) {
	d := len(x)
	C := make([]*pbc.Element, d)
	rho := make([]*big.Int, d)
	o.do(d, func(j int) { C[j], rho[j] = pk.EncRand(big.NewInt(x[j])) })
	pf := proveOfferWith(pk, pol, x, C, rho, ctx, o)
	return C, rho, pf
}

func proveOfferWith(pk *bgn.PublicKey, pol *OfferPolicy, x []int64, C []*pbc.Element, rho []*big.Int, ctx []byte, o *Opts) *OfferProof {
	d := len(x)
	t := offerTranscript(pk, pol, C, ctx)
	S := int64(0)
	rhoS := new(big.Int)
	for j := 0; j < d; j++ {
		S += pol.W[j] * x[j]
		rhoS.Add(rhoS, new(big.Int).Mul(big.NewInt(pol.W[j]), rho[j]))
	}
	rhoS.Mod(rhoS, pk.N)
	provers := make([]*rangeProver, d+1)
	for j := 0; j < d; j++ {
		provers[j] = newRangeProver(pk, x[j], rho[j], pol.M[j])
	}
	provers[d] = newRangeProver(pk, S, rhoS, pol.Br)
	for j, p := range provers {
		p.commit(t, fmt.Sprintf("r%d", j), o)
	}
	c := t.Challenge("offer")
	pf := &OfferProof{C: c, Attr: make([]*RangeProof, d)}
	for j := 0; j < d; j++ {
		pf.Attr[j] = provers[j].respond(c)
	}
	pf.Score = provers[d].respond(c)
	return pf
}

// ProveOfferRaw proves for given ciphertexts and randomness (used by the
// attack injections that tamper with ciphertexts or values).
func ProveOfferRaw(pk *bgn.PublicKey, pol *OfferPolicy, x []int64, C []*pbc.Element, rho []*big.Int, ctx []byte, o *Opts) *OfferProof {
	return proveOfferWith(pk, pol, x, C, rho, ctx, o)
}

func offerTranscript(pk *bgn.PublicKey, pol *OfferPolicy, C []*pbc.Element, ctx []byte) *Transcript {
	t := NewTranscript("OPERA/pi_off/v1")
	t.Bytes("ctx", ctx)
	t.Bytes("pk", pk.ID[:])
	t.U64("d", uint64(len(C)))
	for j := range C {
		t.U64("W", uint64(pol.W[j]))
		t.U64("M", uint64(pol.M[j]))
		t.Bytes("C", pk.EncodeG1(C[j]))
	}
	t.U64("Br", uint64(pol.Br))
	return t
}

// VerifyOffer checks π_off for the attribute ciphertexts C.
func VerifyOffer(pk *bgn.PublicKey, pol *OfferPolicy, C []*pbc.Element, ctx []byte, pf *OfferProof, o *Opts) error {
	d := len(C)
	if len(pol.W) != d || len(pol.M) != d || len(pf.Attr) != d || pf.Score == nil {
		return fail("offer: shape")
	}
	t := offerTranscript(pk, pol, C, ctx)
	for j := 0; j < d; j++ {
		if pf.Attr[j].M != pol.M[j] {
			return fail("offer: bound")
		}
		if err := pf.Attr[j].recompute(pk, t, fmt.Sprintf("r%d", j), C[j], pf.C, o); err != nil {
			return err
		}
	}
	if pf.Score.M != pol.Br {
		return fail("offer: score bound")
	}
	if err := pf.Score.recompute(pk, t, fmt.Sprintf("r%d", d), ScoreCipher(pk, pol.W, C), pf.C, o); err != nil {
		return err
	}
	if t.Challenge("offer").Cmp(pf.C) != 0 {
		return fail("offer: challenge")
	}
	return nil
}

// Encode writes the proof.
func (pf *OfferProof) Encode(w *codec.Writer, pk *bgn.PublicKey) {
	writeC(w, pf.C)
	for _, rp := range pf.Attr {
		rp.encode(w, pk)
	}
	pf.Score.encode(w, pk)
}

// DecodeOfferProof parses a proof for the policy.
func DecodeOfferProof(r *codec.Reader, pk *bgn.PublicKey, pol *OfferPolicy, o *Opts) *OfferProof {
	pf := &OfferProof{C: readC(r), Attr: make([]*RangeProof, len(pol.M))}
	for j := range pol.M {
		pf.Attr[j] = decodeRange(r, pk, pol.M[j], o)
		if r.Err != nil {
			return nil
		}
	}
	pf.Score = decodeRange(r, pk, pol.Br, o)
	if r.Err != nil {
		return nil
	}
	return pf
}

// OfferProofSize is the encoded size of π_off.
func OfferProofSize(pk *bgn.PublicKey, pol *OfferPolicy) int {
	n := CLen + RangeProofSize(pk, pol.Br)
	for _, m := range pol.M {
		n += RangeProofSize(pk, m)
	}
	return n
}
