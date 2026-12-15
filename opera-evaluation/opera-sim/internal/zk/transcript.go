// Package zk implements OPERA's non-interactive zero-knowledge proofs as
// Fiat–Shamir-compiled sigma protocols:
//
//   - RangeProof / OfferProof (π_off): bit-decomposition range proofs on
//     BGN ciphertexts with CDS OR-proofs, the weighted-sum score bound and
//     group membership (checked when ciphertexts are decoded);
//   - TokenProof (π_tok): round token well-formedness;
//   - CrossKeyProof (π_xk): the same mask under two sellers' keys;
//   - InputProof (π_in): the committed round input is the decryption of Y;
//   - ChiProof (χ): the comparison evidence, a range proof on Pedersen
//     commitments in ristretto255;
//   - KeyProof: key validity (Π^mod, PoK of q1 for Z2, no small factors).
//
// Challenges have Kappa bits. Integer responses (used where a witness is
// shared between groups of different orders) hide the witness up to
// statistical distance 2^-LambdaS.
package zk

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math/big"
)

// Security parameters.
const (
	Kappa   = 128 // challenge bits
	LambdaS = 80  // statistical hiding of integer responses
	CLen    = Kappa / 8
)

// Transcript is a Fiat–Shamir transcript (SHA-256, length-prefixed,
// domain-separated). Every proof binds the protocol context (session,
// round, parties, chain link) before any statement data.
type Transcript struct {
	h hash.Hash
	n uint32
}

// NewTranscript starts a transcript for a proof type.
func NewTranscript(domain string) *Transcript {
	t := &Transcript{h: sha256.New()}
	t.Bytes("domain", []byte(domain))
	return t
}

// Bytes absorbs a labelled byte string.
func (t *Transcript) Bytes(label string, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(label)))
	t.h.Write(l[:])
	t.h.Write([]byte(label))
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	t.h.Write(l[:])
	t.h.Write(b)
}

// Int absorbs an integer (sign and magnitude).
func (t *Transcript) Int(label string, x *big.Int) {
	b := x.Bytes()
	if x.Sign() < 0 {
		b = append([]byte{1}, b...)
	} else {
		b = append([]byte{0}, b...)
	}
	t.Bytes(label, b)
}

// U64 absorbs an unsigned integer.
func (t *Transcript) U64(label string, v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	t.Bytes(label, b[:])
}

// Challenge returns a Kappa-bit challenge and absorbs it.
func (t *Transcript) Challenge(label string) *big.Int {
	t.n++
	t.U64("challenge:"+label, uint64(t.n))
	d := t.h.Sum(nil)
	c := new(big.Int).SetBytes(d[:CLen])
	t.Bytes("c", d[:CLen])
	return c
}

// Expand returns n pseudo-random bytes derived from the transcript state
// (used for the Π^mod challenges y_i).
func (t *Transcript) Expand(label string, n int) []byte {
	seed := t.h.Sum(nil)
	out := make([]byte, 0, n+32)
	for ctr := uint32(0); len(out) < n; ctr++ {
		h := sha256.New()
		h.Write(seed)
		h.Write([]byte(label))
		var c [4]byte
		binary.BigEndian.PutUint32(c[:], ctr)
		h.Write(c[:])
		out = h.Sum(out)
	}
	return out[:n]
}

// xorC returns a XOR b on Kappa bits.
func xorC(a, b *big.Int) *big.Int { return new(big.Int).Xor(a, b) }

var kappaBound = new(big.Int).Lsh(big.NewInt(1), Kappa)

// randBits returns a uniform integer in [0, 2^bits).
func randBits(bits int) *big.Int {
	return randBelow(new(big.Int).Lsh(big.NewInt(1), uint(bits)))
}

// IntRespBits is the bit length bound of an integer response for a
// witness of witBits bits: witBits + Kappa + LambdaS, plus one for the sum.
func IntRespBits(witBits int) int { return witBits + Kappa + LambdaS + 1 }
