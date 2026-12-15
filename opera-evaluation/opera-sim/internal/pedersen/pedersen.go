// Package pedersen provides Pedersen commitments com = G^v H^ω in the
// prime-order ristretto255 group, which OPERA uses for the round input
// commitments and the comparison evidence χ.
package pedersen

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"math/big"

	"github.com/gtank/ristretto255"
)

// Order is the prime order ℓ of ristretto255.
var Order, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// G is the standard base point; H is a nothing-up-my-sleeve generator.
var (
	G = ristretto255.NewGeneratorElement()
	H = func() *ristretto255.Element {
		d := sha512.Sum512([]byte("OPERA/pedersen/H/v1"))
		return ristretto255.NewElement().FromUniformBytes(d[:])
	}()
)

// PointLen and ScalarLen are the encoding sizes.
const (
	PointLen  = 32
	ScalarLen = 32
)

// ErrDecode is returned for non-canonical encodings.
var ErrDecode = errors.New("pedersen: invalid encoding")

// Scalar converts an integer (possibly negative or large) to a scalar.
func Scalar(x *big.Int) *ristretto255.Scalar {
	r := new(big.Int).Mod(x, Order)
	var le [64]byte
	b := r.Bytes()
	for i := range b {
		le[i] = b[len(b)-1-i]
	}
	return ristretto255.NewScalar().FromUniformBytes(le[:])
}

// ScalarInt converts an int64.
func ScalarInt(x int64) *ristretto255.Scalar { return Scalar(big.NewInt(x)) }

// RandScalar returns a uniform scalar.
func RandScalar() *ristretto255.Scalar {
	var b [64]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return ristretto255.NewScalar().FromUniformBytes(b[:])
}

// Commit returns G^v H^ω.
func Commit(v, omega *ristretto255.Scalar) *ristretto255.Element {
	return ristretto255.NewElement().VarTimeMultiScalarMult(
		[]*ristretto255.Scalar{v, omega}, []*ristretto255.Element{G, H})
}

// CommitInt commits to an integer.
func CommitInt(v int64, omega *ristretto255.Scalar) *ristretto255.Element {
	return Commit(ScalarInt(v), omega)
}

// MulH returns H^x.
func MulH(x *ristretto255.Scalar) *ristretto255.Element {
	return ristretto255.NewElement().ScalarMult(x, H)
}

// DecodePoint parses a canonical 32-byte encoding.
func DecodePoint(b []byte) (*ristretto255.Element, error) {
	if len(b) != PointLen {
		return nil, ErrDecode
	}
	e := ristretto255.NewElement()
	if err := e.Decode(b); err != nil {
		return nil, ErrDecode
	}
	return e, nil
}

// DecodeScalar parses a canonical 32-byte scalar.
func DecodeScalar(b []byte) (*ristretto255.Scalar, error) {
	if len(b) != ScalarLen {
		return nil, ErrDecode
	}
	s := ristretto255.NewScalar()
	if err := s.Decode(b); err != nil {
		return nil, ErrDecode
	}
	return s, nil
}

// Equal reports whether two points are equal.
func Equal(a, b *ristretto255.Element) bool { return a.Equal(b) == 1 }
