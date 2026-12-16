package zk

import (
	"math/big"

	"github.com/Nik-U/pbc"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
)

// Token is a seller's round token under its own key:
// A = C_score·h^rr (re-randomised score), C = Enc(α) with α in [1, Amax],
// E = Enc(β) with β in [0, Emax].
type Token struct {
	A, C, E *pbc.Element
}

// TokenSecret holds the token witness.
type TokenSecret struct {
	RR, Alpha, Xi, Beta, Zeta *big.Int
}

// TokenProof is π_tok.
type TokenProof struct {
	Ch    *big.Int
	ZRR   *big.Int
	Alpha *RangeProof // on C·g^-1, bound Amax-1
	Beta  *RangeProof // on E, bound Emax
}

func tokenTranscript(pk *bgn.PublicKey, cScore *pbc.Element, tk *Token, amax, emax int64, ctx []byte) *Transcript {
	t := NewTranscript("OPERA/pi_tok/v1")
	t.Bytes("ctx", ctx)
	t.Bytes("pk", pk.ID[:])
	t.U64("Amax", uint64(amax))
	t.U64("Emax", uint64(emax))
	t.Bytes("Cscore", pk.EncodeG1(cScore))
	t.Bytes("A", pk.EncodeG1(tk.A))
	t.Bytes("C", pk.EncodeG1(tk.C))
	t.Bytes("E", pk.EncodeG1(tk.E))
	return t
}

// MakeToken samples α in [1,Amax], β in [0,Emax] and builds the token.
// Values outside the ranges can be forced by the attack injections.
func MakeToken(pk *bgn.PublicKey, cScore *pbc.Element, alpha, beta int64) (*Token, *TokenSecret) {
	s := &TokenSecret{RR: pk.RandZN(), Alpha: big.NewInt(alpha), Xi: pk.RandZN(), Beta: big.NewInt(beta), Zeta: pk.RandZN()}
	tk := &Token{
		A: pk.Mul(cScore, pk.ExpH(s.RR)),
		C: pk.Enc(s.Alpha, s.Xi),
		E: pk.Enc(s.Beta, s.Zeta),
	}
	return tk, s
}

// ProveToken proves π_tok.
func ProveToken(pk *bgn.PublicKey, cScore *pbc.Element, tk *Token, s *TokenSecret, amax, emax int64, ctx []byte, o *Opts) *TokenProof {
	t := tokenTranscript(pk, cScore, tk, amax, emax, ctx)
	sch := &schnorrH{pk: pk, w: s.RR}
	sch.commit(t, "rr")
	pa := newRangeProver(pk, s.Alpha.Int64()-1, s.Xi, amax-1)
	pa.commit(t, "alpha", o)
	pb := newRangeProver(pk, s.Beta.Int64(), s.Zeta, emax)
	pb.commit(t, "beta", o)
	c := t.Challenge("tok")
	return &TokenProof{Ch: c, ZRR: sch.respond(c), Alpha: pa.respond(c), Beta: pb.respond(c)}
}

// VerifyToken checks π_tok against the admitted score ciphertext.
func VerifyToken(pk *bgn.PublicKey, cScore *pbc.Element, tk *Token, amax, emax int64, ctx []byte, pf *TokenProof, o *Opts) error {
	if pf.Alpha == nil || pf.Beta == nil || pf.Alpha.M != amax-1 || pf.Beta.M != emax {
		return fail("tok: shape")
	}
	t := tokenTranscript(pk, cScore, tk, amax, emax, ctx)
	schnorrHRecompute(pk, t, "rr", pk.Div(tk.A, cScore), pf.ZRR, pf.Ch)
	if err := pf.Alpha.recompute(pk, t, "alpha", pk.Div(tk.C, pk.G), pf.Ch, o); err != nil {
		return err
	}
	if err := pf.Beta.recompute(pk, t, "beta", tk.E, pf.Ch, o); err != nil {
		return err
	}
	if t.Challenge("tok").Cmp(pf.Ch) != 0 {
		return fail("tok: challenge")
	}
	return nil
}

// Encode writes the token and proof.
func (pf *TokenProof) Encode(w *codec.Writer, pk *bgn.PublicKey) {
	writeC(w, pf.Ch)
	writeZN(w, pk, pf.ZRR)
	pf.Alpha.encode(w, pk)
	pf.Beta.encode(w, pk)
}

// DecodeTokenProof parses π_tok.
func DecodeTokenProof(r *codec.Reader, pk *bgn.PublicKey, amax, emax int64, o *Opts) *TokenProof {
	pf := &TokenProof{Ch: readC(r), ZRR: readZN(r, pk)}
	pf.Alpha = decodeRange(r, pk, amax-1, o)
	if r.Err != nil {
		return nil
	}
	pf.Beta = decodeRange(r, pk, emax, o)
	if r.Err != nil {
		return nil
	}
	return pf
}

// EncodeToken / DecodeToken write and read the three ciphertexts.
func (tk *Token) Encode(w *codec.Writer, pk *bgn.PublicKey) {
	w.Raw(pk.EncodeG1(tk.A))
	w.Raw(pk.EncodeG1(tk.C))
	w.Raw(pk.EncodeG1(tk.E))
}

func DecodeToken(r *codec.Reader, pk *bgn.PublicKey, o *Opts) *Token {
	e := decodeG1s(r, pk, 3, o)
	if e == nil {
		return nil
	}
	return &Token{A: e[0], C: e[1], E: e[2]}
}

// ---------------------------------------------------------------------
// Cross-key messages (π_xk).

// CrossKey is sent by seller j to seller i: B = Enc_i(α_j), F = Enc_i(β_j).
type CrossKey struct {
	B, F *pbc.Element
}

// CrossKeySecret is the randomness of B and F.
type CrossKeySecret struct{ U, Z *big.Int }

// CrossKeyProof is π_xk: B (under pk_i) and C_j (under pk_j) encrypt the
// same α_j, and F and E_j the same β_j. α and β are shared between groups
// of different orders, so their responses are integers.
type CrossKeyProof struct {
	Ch            *big.Int
	ZAlpha, ZBeta *big.Int // integers
	ZXi, ZZeta    *big.Int // mod N_j
	ZU, ZZ        *big.Int // mod N_i
}

// MakeCrossKey encrypts α_j and β_j under the opponent's key pkI.
func MakeCrossKey(pkI *bgn.PublicKey, alpha, beta *big.Int) (*CrossKey, *CrossKeySecret) {
	s := &CrossKeySecret{U: pkI.RandZN(), Z: pkI.RandZN()}
	return &CrossKey{B: pkI.Enc(alpha, s.U), F: pkI.Enc(beta, s.Z)}, s
}

func xkTranscript(pkJ, pkI *bgn.PublicKey, tkJ *Token, xk *CrossKey, amax, emax int64, ctx []byte) *Transcript {
	t := NewTranscript("OPERA/pi_xk/v1")
	t.Bytes("ctx", ctx)
	t.Bytes("pkj", pkJ.ID[:])
	t.Bytes("pki", pkI.ID[:])
	t.U64("Amax", uint64(amax))
	t.U64("Emax", uint64(emax))
	t.Bytes("Cj", pkJ.EncodeG1(tkJ.C))
	t.Bytes("Ej", pkJ.EncodeG1(tkJ.E))
	t.Bytes("B", pkI.EncodeG1(xk.B))
	t.Bytes("F", pkI.EncodeG1(xk.F))
	return t
}

func xkBits(amax, emax int64) (int, int) { return IntRespBits(bitLen(amax)), IntRespBits(bitLen(emax)) }

// ProveCrossKey proves π_xk for seller j's token secret and cross-key secret.
func ProveCrossKey(pkJ, pkI *bgn.PublicKey, tkJ *Token, sJ *TokenSecret, xk *CrossKey, sx *CrossKeySecret, amax, emax int64, ctx []byte, o *Opts) *CrossKeyProof {
	t := xkTranscript(pkJ, pkI, tkJ, xk, amax, emax, ctx)
	ab, bb := xkBits(amax, emax)
	ka := randBits(ab - 1)
	kb := randBits(bb - 1)
	kxi, kzeta := pkJ.RandZN(), pkJ.RandZN()
	ku, kz := pkI.RandZN(), pkI.RandZN()
	T := make([][]byte, 4)
	o.do(4, func(i int) {
		switch i {
		case 0:
			T[0] = pkJ.EncodeG1(pkJ.Enc(ka, kxi))
		case 1:
			T[1] = pkI.EncodeG1(pkI.Enc(ka, ku))
		case 2:
			T[2] = pkJ.EncodeG1(pkJ.Enc(kb, kzeta))
		case 3:
			T[3] = pkI.EncodeG1(pkI.Enc(kb, kz))
		}
	})
	for i, b := range T {
		t.Bytes("T"+string(rune('1'+i)), b)
	}
	c := t.Challenge("xk")
	lin := func(k, w, mod *big.Int) *big.Int {
		z := new(big.Int).Mul(c, w)
		z.Add(z, k)
		if mod != nil {
			z.Mod(z, mod)
		}
		return z
	}
	return &CrossKeyProof{
		Ch: c, ZAlpha: lin(ka, sJ.Alpha, nil), ZBeta: lin(kb, sJ.Beta, nil),
		ZXi: lin(kxi, sJ.Xi, pkJ.N), ZZeta: lin(kzeta, sJ.Zeta, pkJ.N),
		ZU: lin(ku, sx.U, pkI.N), ZZ: lin(kz, sx.Z, pkI.N),
	}
}

// VerifyCrossKey checks π_xk (run by the receiving seller i).
func VerifyCrossKey(pkJ, pkI *bgn.PublicKey, tkJ *Token, xk *CrossKey, amax, emax int64, ctx []byte, pf *CrossKeyProof, o *Opts) error {
	ab, bb := xkBits(amax, emax)
	if pf.ZAlpha.Sign() < 0 || pf.ZAlpha.BitLen() > ab || pf.ZBeta.Sign() < 0 || pf.ZBeta.BitLen() > bb {
		return fail("xk: response range")
	}
	t := xkTranscript(pkJ, pkI, tkJ, xk, amax, emax, ctx)
	c := pf.Ch
	T := make([][]byte, 4)
	o.do(4, func(i int) {
		switch i {
		case 0:
			T[0] = pkJ.EncodeG1(pkJ.Mul(pkJ.Enc(pf.ZAlpha, pf.ZXi), pkJ.Inv(pkJ.Exp(tkJ.C, c))))
		case 1:
			T[1] = pkI.EncodeG1(pkI.Mul(pkI.Enc(pf.ZAlpha, pf.ZU), pkI.Inv(pkI.Exp(xk.B, c))))
		case 2:
			T[2] = pkJ.EncodeG1(pkJ.Mul(pkJ.Enc(pf.ZBeta, pf.ZZeta), pkJ.Inv(pkJ.Exp(tkJ.E, c))))
		case 3:
			T[3] = pkI.EncodeG1(pkI.Mul(pkI.Enc(pf.ZBeta, pf.ZZ), pkI.Inv(pkI.Exp(xk.F, c))))
		}
	})
	for i, b := range T {
		t.Bytes("T"+string(rune('1'+i)), b)
	}
	if t.Challenge("xk").Cmp(c) != 0 {
		return fail("xk: challenge")
	}
	return nil
}

// Encode writes the cross-key ciphertexts (under pkI) and the proof.
func (xk *CrossKey) Encode(w *codec.Writer, pkI *bgn.PublicKey) {
	w.Raw(pkI.EncodeG1(xk.B))
	w.Raw(pkI.EncodeG1(xk.F))
}

// DecodeCrossKey reads B and F under pkI.
func DecodeCrossKey(r *codec.Reader, pkI *bgn.PublicKey, o *Opts) *CrossKey {
	e := decodeG1s(r, pkI, 2, o)
	if e == nil {
		return nil
	}
	return &CrossKey{B: e[0], F: e[1]}
}

// Encode writes π_xk.
func (pf *CrossKeyProof) Encode(w *codec.Writer, pkJ, pkI *bgn.PublicKey, amax, emax int64) {
	ab, bb := xkBits(amax, emax)
	writeC(w, pf.Ch)
	w.Fixed(pf.ZAlpha, codec.Bytes(ab))
	w.Fixed(pf.ZBeta, codec.Bytes(bb))
	writeZN(w, pkJ, pf.ZXi)
	writeZN(w, pkJ, pf.ZZeta)
	writeZN(w, pkI, pf.ZU)
	writeZN(w, pkI, pf.ZZ)
}

// DecodeCrossKeyProof parses π_xk.
func DecodeCrossKeyProof(r *codec.Reader, pkJ, pkI *bgn.PublicKey, amax, emax int64) *CrossKeyProof {
	ab, bb := xkBits(amax, emax)
	pf := &CrossKeyProof{Ch: readC(r), ZAlpha: r.Fixed(codec.Bytes(ab)), ZBeta: r.Fixed(codec.Bytes(bb))}
	pf.ZXi, pf.ZZeta = readZN(r, pkJ), readZN(r, pkJ)
	pf.ZU, pf.ZZ = readZN(r, pkI), readZN(r, pkI)
	if r.Err != nil {
		return nil
	}
	return pf
}
