package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"opera-sim/internal/codec"
	"opera-sim/internal/simnet"
)

// Message types.
const (
	MsgKeyReg uint8 = iota + 1
	MsgRequest
	MsgCFO
	MsgOffer
	MsgOfferAck
	MsgAdmission
	MsgRoundStart
	MsgToken
	MsgCrossKey
	MsgCommit
	MsgInProof
	MsgReceipt
	MsgRoundResult
	MsgCert
	MsgAbort
	MsgComplaint
	MsgDone
	msgMax
)

// TypeName returns the traffic-counter name of a message type.
func TypeName(t uint8) string {
	switch t {
	case MsgKeyReg:
		return "keyreg"
	case MsgRequest:
		return "control.request"
	case MsgCFO:
		return "control.cfo"
	case MsgOffer:
		return "offer"
	case MsgOfferAck:
		return "control.ack"
	case MsgAdmission:
		return "admission"
	case MsgRoundStart:
		return "control.start"
	case MsgToken:
		return "token"
	case MsgCrossKey:
		return "crosskey"
	case MsgCommit:
		return "commit"
	case MsgInProof:
		return "inproof"
	case MsgReceipt:
		return "receipt"
	case MsgRoundResult:
		return "control.result"
	case MsgCert:
		return "certificate"
	case MsgAbort:
		return "control.abort"
	case MsgComplaint:
		return "control.complaint"
	case MsgDone:
		return "control.done"
	}
	return fmt.Sprintf("unknown%d", t)
}

// Header is the signed message header.
type Header struct {
	Type     uint8
	From, To simnet.PartyID
	Sid      [16]byte
	Fn       uint32 // request (function) index r
	Round    uint16
}

const headerLen = 1 + 2 + 2 + 16 + 4 + 2

// SigLen is the Ed25519 signature size.
const SigLen = ed25519.SignatureSize

// ErrSig is returned for invalid signatures.
var ErrSig = errors.New("protocol: bad signature")

// ErrHeader is returned for malformed or mismatching headers.
var ErrHeader = errors.New("protocol: bad header")

// Seal encodes header and body and appends a signature (nil key: unsigned).
func Seal(h Header, body []byte, key ed25519.PrivateKey) []byte {
	var w codec.Writer
	w.U8(h.Type)
	w.U16(uint16(h.From))
	w.U16(uint16(h.To))
	w.Raw(h.Sid[:])
	w.U32(h.Fn)
	w.U16(h.Round)
	w.Var(body)
	if key != nil {
		w.Raw(ed25519.Sign(key, w.B))
	}
	return w.B
}

// Open parses a sealed message; pub returns the signer's key (nil for
// unsigned messages).
func Open(data []byte, pub func(simnet.PartyID) ed25519.PublicKey) (Header, []byte, error) {
	var h Header
	r := codec.NewReader(data)
	h.Type = r.U8()
	h.From = simnet.PartyID(r.U16())
	h.To = simnet.PartyID(r.U16())
	copy(h.Sid[:], r.Raw(16))
	h.Fn = r.U32()
	h.Round = r.U16()
	body := r.Var(64 << 20)
	if r.Err != nil {
		return h, nil, r.Err
	}
	if h.Type == 0 || h.Type >= msgMax {
		return h, nil, ErrHeader
	}
	signedLen := len(data) - r.Remaining()
	key := pub(h.From)
	if key != nil {
		sig := r.Raw(SigLen)
		if err := r.Done(); err != nil {
			return h, nil, err
		}
		if !ed25519.Verify(key, data[:signedLen], sig) {
			return h, nil, ErrSig
		}
	} else if err := r.Done(); err != nil {
		return h, nil, err
	}
	return h, body, nil
}

// Hash is SHA-256 with a domain label.
func Hash(label string, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(label))
	for _, p := range parts {
		var l [4]byte
		l[0], l[1], l[2], l[3] = byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p))
		h.Write(l[:])
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ---------------------------------------------------------------------
// Policy.

// Policy is the buyer's request policy for one function.
type Policy struct {
	D          int
	W, M       []int64
	Dir        []int8 // +1: larger raw value is better; -1: smaller is better
	Br         int64
	Amax, Emax int64
	Width      int
	Version    string
	K          int // invited sellers
}

// Encode returns the canonical encoding.
func (p *Policy) Encode() []byte {
	var w codec.Writer
	w.U16(uint16(p.D))
	for j := 0; j < p.D; j++ {
		w.I64(p.W[j])
		w.I64(p.M[j])
		w.U8(uint8(p.Dir[j]))
	}
	w.I64(p.Br)
	w.I64(p.Amax)
	w.I64(p.Emax)
	w.U16(uint16(p.Width))
	w.Var([]byte(p.Version))
	w.U16(uint16(p.K))
	return w.B
}

// DecodePolicy parses a policy.
func DecodePolicy(b []byte) (*Policy, error) {
	r := codec.NewReader(b)
	p := &Policy{D: r.Count(64)}
	p.W, p.M, p.Dir = make([]int64, p.D), make([]int64, p.D), make([]int8, p.D)
	for j := 0; j < p.D; j++ {
		p.W[j], p.M[j], p.Dir[j] = r.I64(), r.I64(), int8(r.U8())
	}
	p.Br, p.Amax, p.Emax = r.I64(), r.I64(), r.I64()
	p.Width = int(r.U16())
	p.Version = string(r.Var(64))
	p.K = int(r.U16())
	if err := r.Done(); err != nil {
		return nil, err
	}
	for j := 0; j < p.D; j++ {
		if p.W[j] <= 0 || p.M[j] < 0 || p.M[j] > 1<<40 {
			return nil, errors.New("policy: bad attribute bounds")
		}
	}
	if p.Br <= 0 || p.Amax < 1 || p.Emax < 0 {
		return nil, errors.New("policy: bad bounds")
	}
	return p, nil
}

// Digest returns H(policy).
func (p *Policy) Digest() [32]byte { return Hash("OPERA/policy", p.Encode()) }

// Score returns S = sum W_j x_j.
func (p *Policy) Score(x []int64) int64 {
	s := int64(0)
	for j := range x {
		s += p.W[j] * x[j]
	}
	return s
}
