package zk

import (
	"crypto/rand"
	"errors"
	"math/big"

	"github.com/Nik-U/pbc"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
)

// ErrVerify is wrapped by every verification failure.
var ErrVerify = errors.New("zk: verification failed")

// VerifyError names the failing sub-check.
type VerifyError struct{ Check string }

func (e *VerifyError) Error() string { return "zk: verification failed: " + e.Check }
func (e *VerifyError) Unwrap() error { return ErrVerify }

func fail(check string) error { return &VerifyError{Check: check} }

func randBelow(n *big.Int) *big.Int {
	x, err := rand.Int(rand.Reader, n)
	if err != nil {
		panic(err)
	}
	return x
}

// schnorrH proves knowledge of w with X = h^w in one key.
type schnorrH struct {
	pk *bgn.PublicKey
	w  *big.Int
	k  *big.Int
}

func (s *schnorrH) commit(t *Transcript, label string) {
	s.k = s.pk.RandZN()
	t.Bytes(label, s.pk.EncodeG1(s.pk.ExpH(s.k)))
}

func (s *schnorrH) respond(c *big.Int) *big.Int {
	z := new(big.Int).Mul(c, s.w)
	z.Add(z, s.k)
	return z.Mod(z, s.pk.N)
}

// schnorrHRecompute appends T = h^z · X^-c.
func schnorrHRecompute(pk *bgn.PublicKey, t *Transcript, label string, X *pbc.Element, z, c *big.Int) {
	T := pk.Mul(pk.ExpH(z), pk.Inv(pk.Exp(X, c)))
	t.Bytes(label, pk.EncodeG1(T))
}

// writeZN / readZN encode values mod N with |N| bytes.
func writeZN(w *codec.Writer, pk *bgn.PublicKey, x *big.Int) { w.Fixed(x, pk.NLen()) }
func readZN(r *codec.Reader, pk *bgn.PublicKey) *big.Int     { return r.FixedBelow(pk.NLen(), pk.N) }

func writeC(w *codec.Writer, c *big.Int) { w.Fixed(c, CLen) }
func readC(r *codec.Reader) *big.Int     { return r.FixedBelow(CLen, kappaBound) }

func readG1(r *codec.Reader, pk *bgn.PublicKey, m bgn.Membership) *pbc.Element {
	b := r.Raw(pk.G1Len())
	if r.Err != nil {
		return nil
	}
	e, err := pk.DecodeG1(b, m)
	if err != nil {
		r.Fail(err)
		return nil
	}
	return e
}

// bitLen returns the number of bits needed for values in [0, m].
func bitLen(m int64) int { return big.NewInt(m).BitLen() }
