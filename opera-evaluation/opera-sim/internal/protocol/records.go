package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"

	"github.com/gtank/ristretto255"

	"opera-sim/internal/codec"
	"opera-sim/internal/pedersen"
	"opera-sim/internal/zk"
)

// RoundCtx is ctx_{r,t} = (sid, r, aid, t, D_i, D_j, ℓ_{t-1}).
type RoundCtx struct {
	Sid  [16]byte
	R    uint32
	Aid  [32]byte
	T    uint16
	I, J uint16 // seller indices
	Prev [32]byte
}

// Bytes returns the canonical encoding.
func (c *RoundCtx) Bytes() []byte {
	var w codec.Writer
	w.Raw(c.Sid[:])
	w.U32(c.R)
	w.Raw(c.Aid[:])
	w.U16(c.T)
	w.U16(c.I)
	w.U16(c.J)
	w.Raw(c.Prev[:])
	return w.B
}

const roundCtxLen = 16 + 4 + 32 + 2 + 2 + 2 + 32

func decodeRoundCtx(r *codec.Reader) RoundCtx {
	var c RoundCtx
	copy(c.Sid[:], r.Raw(16))
	c.R = r.U32()
	copy(c.Aid[:], r.Raw(32))
	c.T = r.U16()
	c.I = r.U16()
	c.J = r.U16()
	copy(c.Prev[:], r.Raw(32))
	return c
}

// ProofCtx is the context string bound into the round proofs of seller
// `self` (so a token cannot be replayed by the other seller or elsewhere).
func (c *RoundCtx) ProofCtx(self int) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(self))
	h := Hash("OPERA/roundctx", c.Bytes(), b[:])
	return h[:]
}

// Receipt is rcpt = (ctx, H(st), γ, ℓ, χ), signed by the comparison
// functionality. Gamma = 1 means D_i (the left side) won.
type Receipt struct {
	Ctx    RoundCtx
	StHash [32]byte
	Gamma  uint8
	TieOff uint8
	ComI   [32]byte
	ComJ   [32]byte
	Link   [32]byte
	W      int
	Chi    *zk.ChiProof // nil for the Ideal versions
	Sig    []byte
}

// LinkHash computes ℓ_t = H(ℓ_{t-1}, ctx, H(st), γ).
func LinkHash(ctx *RoundCtx, st [32]byte, gamma uint8) [32]byte {
	return Hash("OPERA/link", ctx.Prev[:], ctx.Bytes(), st[:], []byte{gamma})
}

func (rc *Receipt) signedBytes() []byte {
	var w codec.Writer
	w.Raw(rc.Ctx.Bytes())
	w.Raw(rc.StHash[:])
	w.U8(rc.Gamma)
	w.U8(rc.TieOff)
	w.Raw(rc.ComI[:])
	w.Raw(rc.ComJ[:])
	w.Raw(rc.Link[:])
	w.U16(uint16(rc.W))
	if rc.Chi != nil {
		w.U8(1)
		rc.Chi.Encode(&w)
	} else {
		w.U8(0)
	}
	return w.B
}

// Sign signs the receipt.
func (rc *Receipt) Sign(key ed25519.PrivateKey) { rc.Sig = ed25519.Sign(key, rc.signedBytes()) }

// Encode returns the receipt encoding.
func (rc *Receipt) Encode() []byte {
	b := rc.signedBytes()
	return append(b, rc.Sig...)
}

// DecodeReceipt parses a receipt.
func DecodeReceipt(r *codec.Reader) *Receipt {
	rc := &Receipt{Ctx: decodeRoundCtx(r)}
	copy(rc.StHash[:], r.Raw(32))
	rc.Gamma = r.U8()
	rc.TieOff = r.U8()
	copy(rc.ComI[:], r.Raw(32))
	copy(rc.ComJ[:], r.Raw(32))
	copy(rc.Link[:], r.Raw(32))
	rc.W = int(r.U16())
	if rc.W > 128 {
		r.Fail(codec.ErrTooLarge)
	}
	switch flag := r.U8(); {
	case r.Err != nil:
	case flag == 1:
		rc.Chi = zk.DecodeChi(r, rc.W)
	case flag != 0:
		r.Fail(codec.ErrValue) // canonical presence flag only
	}
	rc.Sig = append([]byte(nil), r.Raw(SigLen)...)
	if r.Err != nil {
		return nil
	}
	return rc
}

// Winner returns the winning seller index.
func (rc *Receipt) Winner() int {
	if rc.Gamma == 1 {
		return int(rc.Ctx.I)
	}
	return int(rc.Ctx.J)
}

// Loser returns the losing seller index.
func (rc *Receipt) Loser() int {
	if rc.Gamma == 1 {
		return int(rc.Ctx.J)
	}
	return int(rc.Ctx.I)
}

// Errors of receipt verification.
var (
	ErrReceiptSig   = errors.New("receipt: signature")
	ErrReceiptLink  = errors.New("receipt: chain link")
	ErrReceiptChi   = errors.New("receipt: chi")
	ErrReceiptTie   = errors.New("receipt: tie offset")
	ErrReceiptShape = errors.New("receipt: shape")
)

// VerifyReceipt checks signature, link, tie offset and χ.
func VerifyReceipt(rc *Receipt, cmpPub ed25519.PublicKey, w int, ideal bool, o *zk.Opts) error {
	if !ed25519.Verify(cmpPub, rc.signedBytes(), rc.Sig) {
		return ErrReceiptSig
	}
	if rc.Gamma > 1 || rc.W != w {
		return ErrReceiptShape
	}
	if rc.Link != LinkHash(&rc.Ctx, rc.StHash, rc.Gamma) {
		return ErrReceiptLink
	}
	if rc.TieOff != uint8(TieOffset(rc.Winner(), rc.Loser())) {
		return ErrReceiptTie
	}
	if ideal {
		if rc.Chi != nil {
			return ErrReceiptShape
		}
		return nil
	}
	if rc.Chi == nil {
		return ErrReceiptChi
	}
	ci, err1 := pedersen.DecodePoint(rc.ComI[:])
	cj, err2 := pedersen.DecodePoint(rc.ComJ[:])
	if err1 != nil || err2 != nil {
		return ErrReceiptChi
	}
	win, lose := ci, cj
	if rc.Gamma == 0 {
		win, lose = cj, ci
	}
	P := zk.ChiStatement(win, lose, int64(rc.TieOff))
	ctxh := Hash("OPERA/chi", rc.Ctx.Bytes(), rc.StHash[:])
	if err := zk.VerifyChi(P, w, ctxh[:], rc.Chi, o); err != nil {
		return ErrReceiptChi
	}
	return nil
}

// ChiCtx is the χ transcript context.
func ChiCtx(ctx *RoundCtx, st [32]byte) []byte {
	h := Hash("OPERA/chi", ctx.Bytes(), st[:])
	return h[:]
}

// ---------------------------------------------------------------------
// Admission and certificate.

// OfferEntry is an admitted offer as recorded in the admission statement
// and in the certificate.
type OfferEntry struct {
	Seller       uint16
	PolicyDigest [32]byte
	OfferHash    [32]byte
	ScoreHash    [32]byte // H(C_score) under the seller's key
	StmtSig      []byte   // seller's signature on (sid, r, seller, policy, offer)
}

// OfferStmt is the statement a seller signs for its offer.
func OfferStmt(sid [16]byte, r uint32, seller uint16, pol, offer [32]byte) []byte {
	var w codec.Writer
	w.Raw([]byte("OPERA/offer-stmt"))
	w.Raw(sid[:])
	w.U32(r)
	w.U16(seller)
	w.Raw(pol[:])
	w.Raw(offer[:])
	return w.B
}

// Admission is the admission authority's statement.
type Admission struct {
	Sid     [16]byte
	R       uint32
	Aid     [32]byte
	CAdm    [32]byte
	Beacon  [32]byte
	Entries []OfferEntry // admitted offers, by seller index
	Sigma   []uint16     // tournament order
	Acks    uint16       // number of offers acknowledged (|V_r|)
	Sig     []byte
}

func (a *Admission) signedBytes() []byte {
	var w codec.Writer
	w.Raw(a.Sid[:])
	w.U32(a.R)
	w.Raw(a.Aid[:])
	w.Raw(a.CAdm[:])
	w.Raw(a.Beacon[:])
	w.U16(uint16(len(a.Entries)))
	for _, e := range a.Entries {
		w.U16(e.Seller)
		w.Raw(e.PolicyDigest[:])
		w.Raw(e.OfferHash[:])
		w.Raw(e.ScoreHash[:])
		w.Raw(e.StmtSig)
	}
	w.U16(uint16(len(a.Sigma)))
	for _, s := range a.Sigma {
		w.U16(s)
	}
	w.U16(a.Acks)
	return w.B
}

// Sign signs the admission statement.
func (a *Admission) Sign(key ed25519.PrivateKey) { a.Sig = ed25519.Sign(key, a.signedBytes()) }

// Encode returns the encoding.
func (a *Admission) Encode() []byte { return append(a.signedBytes(), a.Sig...) }

// DecodeAdmission parses an admission statement.
func DecodeAdmission(r *codec.Reader, maxK int) *Admission {
	a := &Admission{}
	copy(a.Sid[:], r.Raw(16))
	a.R = r.U32()
	copy(a.Aid[:], r.Raw(32))
	copy(a.CAdm[:], r.Raw(32))
	copy(a.Beacon[:], r.Raw(32))
	n := r.Count(maxK)
	a.Entries = make([]OfferEntry, n)
	for i := range a.Entries {
		e := &a.Entries[i]
		e.Seller = r.U16()
		copy(e.PolicyDigest[:], r.Raw(32))
		copy(e.OfferHash[:], r.Raw(32))
		copy(e.ScoreHash[:], r.Raw(32))
		e.StmtSig = append([]byte(nil), r.Raw(SigLen)...)
	}
	m := r.Count(maxK)
	a.Sigma = make([]uint16, m)
	for i := range a.Sigma {
		a.Sigma[i] = r.U16()
	}
	a.Acks = r.U16()
	a.Sig = append([]byte(nil), r.Raw(SigLen)...)
	if r.Err != nil {
		return nil
	}
	return a
}

// VerifySig checks the admission signature.
func (a *Admission) VerifySig(pub ed25519.PublicKey) bool {
	return ed25519.Verify(pub, a.signedBytes(), a.Sig)
}

// CAdmOf computes c_adm = H(entries).
func CAdmOf(entries []OfferEntry) [32]byte {
	var w codec.Writer
	for _, e := range entries {
		w.U16(e.Seller)
		w.Raw(e.PolicyDigest[:])
		w.Raw(e.OfferHash[:])
		w.Raw(e.ScoreHash[:])
	}
	return Hash("OPERA/c_adm", w.B)
}

// AidOf computes aid = H(sid, r, c_adm).
func AidOf(sid [16]byte, r uint32, cadm [32]byte) [32]byte {
	var rb [4]byte
	binary.BigEndian.PutUint32(rb[:], r)
	return Hash("OPERA/aid", sid[:], rb[:], cadm[:])
}

// Certificate is the final certificate sent to the buyer.
type Certificate struct {
	Admission []byte // encoded, signed admission statement
	Receipts  [][]byte
	Winner    uint16
	Final     [32]byte
	Sig       []byte // auctioneer
}

func (c *Certificate) signedBytes() []byte {
	var w codec.Writer
	w.Var(c.Admission)
	w.U16(uint16(len(c.Receipts)))
	for _, r := range c.Receipts {
		w.Var(r)
	}
	w.U16(c.Winner)
	w.Raw(c.Final[:])
	return w.B
}

// Sign signs the certificate.
func (c *Certificate) Sign(key ed25519.PrivateKey) { c.Sig = ed25519.Sign(key, c.signedBytes()) }

// Encode returns the encoding.
func (c *Certificate) Encode() []byte { return append(c.signedBytes(), c.Sig...) }

// DecodeCertificate parses a certificate.
func DecodeCertificate(r *codec.Reader, maxK int) *Certificate {
	c := &Certificate{Admission: r.Var(1 << 24)}
	n := r.Count(maxK)
	for i := 0; i < n && r.Err == nil; i++ {
		c.Receipts = append(c.Receipts, r.Var(1<<20))
	}
	c.Winner = r.U16()
	copy(c.Final[:], r.Raw(32))
	c.Sig = append([]byte(nil), r.Raw(SigLen)...)
	if r.Err != nil {
		return nil
	}
	return c
}

// VerifySig checks the auctioneer's signature.
func (c *Certificate) VerifySig(pub ed25519.PublicKey) bool {
	return ed25519.Verify(pub, c.signedBytes(), c.Sig)
}

// comBytes encodes a commitment.
func comBytes(c *ristretto255.Element) [32]byte {
	var out [32]byte
	copy(out[:], c.Encode(nil))
	return out
}
