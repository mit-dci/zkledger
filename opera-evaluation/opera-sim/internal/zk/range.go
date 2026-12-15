package zk

import (
	"fmt"
	"math/big"

	"github.com/Nik-U/pbc"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
)

// Runner executes n independent tasks. The simulator supplies a runner that
// measures each task and charges the party's cores; nil runs sequentially.
type Runner interface{ Do(n int, f func(i int)) }

// Opts carries the execution options of a prover or verifier.
type Opts struct {
	Run    Runner
	Member bgn.Membership
}

func (o *Opts) do(n int, f func(i int)) {
	if o == nil || o.Run == nil {
		for i := 0; i < n; i++ {
			f(i)
		}
		return
	}
	o.Run.Do(n, f)
}

func (o *Opts) member() bgn.Membership {
	if o == nil {
		return bgn.MemberFull
	}
	return o.Member
}

// RangeCoefs returns the decomposition coefficients for [0, M]:
// 2^i for i < n-1 and M-(2^(n-1)-1) for the last bit, so every value of
// [0, M] and nothing above M is representable.
func RangeCoefs(M int64) []int64 {
	n := bitLen(M)
	c := make([]int64, n)
	for i := 0; i < n-1; i++ {
		c[i] = 1 << uint(i)
	}
	if n > 0 {
		c[n-1] = M - (int64(1)<<uint(n-1) - 1)
	}
	return c
}

// decompose writes x as sum b_i coef_i. For x outside [0, M] it returns
// some bit vector whose sum differs from x, so the proof will not verify.
func decompose(x, M int64) []int64 {
	coef := RangeCoefs(M)
	n := len(coef)
	b := make([]int64, n)
	if n == 0 {
		return b
	}
	rest := x
	if x >= coef[n-1] {
		b[n-1] = 1
		rest = x - coef[n-1]
	}
	for i := 0; i < n-1; i++ {
		b[i] = (rest >> uint(i)) & 1
	}
	return b
}

// RangeProof shows that X = g^x h^ρ encrypts x in [0, M].
type RangeProof struct {
	M    int64
	Bits []*pbc.Element
	C0   []*big.Int
	Z0   []*big.Int
	Z1   []*big.Int
	ZL   *big.Int
}

type rangeProver struct {
	pk   *bgn.PublicKey
	M    int64
	rho  *big.Int
	bits []int64
	r    []*big.Int
	B    []*pbc.Element
	T0   []*pbc.Element
	T1   []*pbc.Element
	k    []*big.Int
	cs   []*big.Int
	zs   []*big.Int
	kL   *big.Int
	rhoL *big.Int
}

func newRangeProver(pk *bgn.PublicKey, x int64, rho *big.Int, M int64) *rangeProver {
	return &rangeProver{pk: pk, M: M, rho: rho, bits: decompose(x, M)}
}

// commit computes the bit ciphertexts and first messages and absorbs them.
func (p *rangeProver) commit(t *Transcript, label string, o *Opts) {
	pk := p.pk
	n := len(p.bits)
	p.r = make([]*big.Int, n)
	p.B = make([]*pbc.Element, n)
	p.T0 = make([]*pbc.Element, n)
	p.T1 = make([]*pbc.Element, n)
	p.k = make([]*big.Int, n)
	p.cs = make([]*big.Int, n)
	p.zs = make([]*big.Int, n)
	o.do(n, func(i int) {
		b := p.bits[i]
		p.r[i] = pk.RandZN()
		p.B[i] = pk.Enc(big.NewInt(b), p.r[i])
		p.k[i] = pk.RandZN()
		p.cs[i] = randBits(Kappa)
		p.zs[i] = pk.RandZN()
		real := pk.ExpH(p.k[i])
		D := p.B[i] // simulated branch statement: B or B/g
		if b == 0 {
			D = pk.Div(p.B[i], pk.G)
		}
		sim := pk.Mul(pk.ExpH(p.zs[i]), pk.Inv(pk.Exp(D, p.cs[i])))
		if b == 0 {
			p.T0[i], p.T1[i] = real, sim
		} else {
			p.T0[i], p.T1[i] = sim, real
		}
	})
	coef := RangeCoefs(p.M)
	p.rhoL = new(big.Int).Set(p.rho)
	for i := range p.bits {
		p.rhoL.Sub(p.rhoL, new(big.Int).Mul(big.NewInt(coef[i]), p.r[i]))
	}
	p.rhoL.Mod(p.rhoL, pk.N)
	p.kL = pk.RandZN()
	TL := pk.ExpH(p.kL)
	for i := 0; i < n; i++ {
		t.Bytes(fmt.Sprintf("%s.B%d", label, i), pk.EncodeG1(p.B[i]))
		t.Bytes(fmt.Sprintf("%s.T0_%d", label, i), pk.EncodeG1(p.T0[i]))
		t.Bytes(fmt.Sprintf("%s.T1_%d", label, i), pk.EncodeG1(p.T1[i]))
	}
	t.Bytes(label+".TL", pk.EncodeG1(TL))
}

func (p *rangeProver) respond(c *big.Int) *RangeProof {
	pk := p.pk
	n := len(p.bits)
	rp := &RangeProof{M: p.M, Bits: p.B, C0: make([]*big.Int, n), Z0: make([]*big.Int, n), Z1: make([]*big.Int, n)}
	for i := 0; i < n; i++ {
		cb := xorC(c, p.cs[i])
		zb := new(big.Int).Mul(cb, p.r[i])
		zb.Add(zb, p.k[i]).Mod(zb, pk.N)
		if p.bits[i] == 0 {
			rp.C0[i], rp.Z0[i], rp.Z1[i] = cb, zb, p.zs[i]
		} else {
			rp.C0[i], rp.Z0[i], rp.Z1[i] = p.cs[i], p.zs[i], zb
		}
	}
	zl := new(big.Int).Mul(c, p.rhoL)
	rp.ZL = zl.Add(zl, p.kL).Mod(zl, pk.N)
	return rp
}

// recompute rebuilds the first messages from the responses and absorbs
// them; the caller compares the final challenge.
func (rp *RangeProof) recompute(pk *bgn.PublicKey, t *Transcript, label string, X *pbc.Element, c *big.Int, o *Opts) error {
	n := len(rp.Bits)
	if n != bitLen(rp.M) || len(rp.C0) != n || len(rp.Z0) != n || len(rp.Z1) != n {
		return fail(label + ": shape")
	}
	T0 := make([]*pbc.Element, n)
	T1 := make([]*pbc.Element, n)
	o.do(n, func(i int) {
		c0 := rp.C0[i]
		c1 := xorC(c, c0)
		T0[i] = pk.Mul(pk.ExpH(rp.Z0[i]), pk.Inv(pk.Exp(rp.Bits[i], c0)))
		D := pk.Div(rp.Bits[i], pk.G)
		T1[i] = pk.Mul(pk.ExpH(rp.Z1[i]), pk.Inv(pk.Exp(D, c1)))
	})
	coef := RangeCoefs(rp.M)
	XL := X
	for i := 0; i < n; i++ {
		XL = pk.Mul(XL, pk.Inv(pk.Exp(rp.Bits[i], big.NewInt(coef[i]))))
	}
	TL := pk.Mul(pk.ExpH(rp.ZL), pk.Inv(pk.Exp(XL, c)))
	for i := 0; i < n; i++ {
		t.Bytes(fmt.Sprintf("%s.B%d", label, i), pk.EncodeG1(rp.Bits[i]))
		t.Bytes(fmt.Sprintf("%s.T0_%d", label, i), pk.EncodeG1(T0[i]))
		t.Bytes(fmt.Sprintf("%s.T1_%d", label, i), pk.EncodeG1(T1[i]))
	}
	t.Bytes(label+".TL", pk.EncodeG1(TL))
	return nil
}

// RangeProofSize is the encoded size in bytes for bound M.
func RangeProofSize(pk *bgn.PublicKey, M int64) int {
	n := bitLen(M)
	return n*(pk.G1Len()+CLen+2*pk.NLen()) + pk.NLen()
}

func (rp *RangeProof) encode(w *codec.Writer, pk *bgn.PublicKey) {
	for i := range rp.Bits {
		w.Raw(pk.EncodeG1(rp.Bits[i]))
		writeC(w, rp.C0[i])
		writeZN(w, pk, rp.Z0[i])
		writeZN(w, pk, rp.Z1[i])
	}
	writeZN(w, pk, rp.ZL)
}

// decodeRange parses a range proof for bound M; the bit ciphertexts are
// membership-checked in parallel.
func decodeRange(r *codec.Reader, pk *bgn.PublicKey, M int64, o *Opts) *RangeProof {
	n := bitLen(M)
	rp := &RangeProof{M: M, Bits: make([]*pbc.Element, n), C0: make([]*big.Int, n), Z0: make([]*big.Int, n), Z1: make([]*big.Int, n)}
	raw := make([][]byte, n)
	for i := 0; i < n; i++ {
		raw[i] = r.Raw(pk.G1Len())
		rp.C0[i] = readC(r)
		rp.Z0[i] = readZN(r, pk)
		rp.Z1[i] = readZN(r, pk)
	}
	rp.ZL = readZN(r, pk)
	if r.Err != nil {
		return nil
	}
	errs := make([]error, n)
	o.do(n, func(i int) { rp.Bits[i], errs[i] = pk.DecodeG1(raw[i], o.member()) })
	for _, err := range errs {
		if err != nil {
			r.Fail(err)
			return nil
		}
	}
	return rp
}

// decodeG1s parses n G1 elements and checks them in parallel.
func decodeG1s(r *codec.Reader, pk *bgn.PublicKey, n int, o *Opts) []*pbc.Element {
	raw := make([][]byte, n)
	for i := range raw {
		raw[i] = r.Raw(pk.G1Len())
	}
	if r.Err != nil {
		return nil
	}
	out := make([]*pbc.Element, n)
	errs := make([]error, n)
	o.do(n, func(i int) { out[i], errs[i] = pk.DecodeG1(raw[i], o.member()) })
	for _, err := range errs {
		if err != nil {
			r.Fail(err)
			return nil
		}
	}
	return out
}
