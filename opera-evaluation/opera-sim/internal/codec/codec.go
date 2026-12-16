// Package codec is a small length-checked binary encoding used by every
// OPERA message. All integers that depend on secrets are written with a
// fixed length, so that message sizes do not depend on inputs (the length
// audit, E9.2, checks this). Readers never panic: errors are sticky and
// reported by Done.
package codec

import (
	"encoding/binary"
	"errors"
	"math/big"
)

// ErrShort and ErrTrailing are returned by Reader.
var (
	ErrShort    = errors.New("codec: truncated input")
	ErrTrailing = errors.New("codec: trailing bytes")
	ErrTooLarge = errors.New("codec: value too large")
	ErrLength   = errors.New("codec: length out of range")
	ErrValue    = errors.New("codec: non-canonical value")
)

// Writer appends encodings to a byte slice.
type Writer struct{ B []byte }

func (w *Writer) U8(v uint8)   { w.B = append(w.B, v) }
func (w *Writer) U16(v uint16) { w.B = binary.BigEndian.AppendUint16(w.B, v) }
func (w *Writer) U32(v uint32) { w.B = binary.BigEndian.AppendUint32(w.B, v) }
func (w *Writer) U64(v uint64) { w.B = binary.BigEndian.AppendUint64(w.B, v) }
func (w *Writer) I64(v int64)  { w.U64(uint64(v)) }

// Raw appends bytes without a length prefix.
func (w *Writer) Raw(b []byte) { w.B = append(w.B, b...) }

// Var appends a u32 length prefix and the bytes.
func (w *Writer) Var(b []byte) { w.U32(uint32(len(b))); w.Raw(b) }

// Fixed appends a non-negative integer as exactly n big-endian bytes.
// It panics if x does not fit: callers size n from public bounds.
func (w *Writer) Fixed(x *big.Int, n int) {
	if x.Sign() < 0 || (x.BitLen()+7)/8 > n {
		panic("codec: integer does not fit its fixed length")
	}
	start := len(w.B)
	w.B = append(w.B, make([]byte, n)...)
	x.FillBytes(w.B[start : start+n])
}

// Reader consumes an encoding. The first error sticks.
type Reader struct {
	b   []byte
	off int
	Err error
}

// NewReader returns a reader over b.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

func (r *Reader) take(n int) []byte {
	if r.Err != nil {
		return nil
	}
	if n < 0 || len(r.b)-r.off < n {
		r.Err = ErrShort
		return nil
	}
	s := r.b[r.off : r.off+n]
	r.off += n
	return s
}

func (r *Reader) U8() uint8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *Reader) U16() uint16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *Reader) U32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *Reader) U64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *Reader) I64() int64 { return int64(r.U64()) }

// Raw returns the next n bytes (a sub-slice of the input).
func (r *Reader) Raw(n int) []byte { return r.take(n) }

// Var reads a length-prefixed byte string of at most max bytes.
func (r *Reader) Var(max int) []byte {
	n := r.U32()
	if r.Err != nil {
		return nil
	}
	if int64(n) > int64(max) {
		r.Err = ErrLength
		return nil
	}
	return r.take(int(n))
}

// Fixed reads an n-byte big-endian integer.
func (r *Reader) Fixed(n int) *big.Int {
	b := r.take(n)
	if b == nil {
		return new(big.Int)
	}
	return new(big.Int).SetBytes(b)
}

// FixedBelow reads an n-byte integer and checks x < bound.
func (r *Reader) FixedBelow(n int, bound *big.Int) *big.Int {
	x := r.Fixed(n)
	if r.Err == nil && x.Cmp(bound) >= 0 {
		r.Err = ErrTooLarge
	}
	return x
}

// Count reads a u16 count and checks it is at most max.
func (r *Reader) Count(max int) int {
	n := int(r.U16())
	if r.Err == nil && n > max {
		r.Err = ErrLength
	}
	if r.Err != nil {
		return 0
	}
	return n
}

// Fail records an error if none is set.
func (r *Reader) Fail(err error) {
	if r.Err == nil {
		r.Err = err
	}
}

// Remaining returns the number of unread bytes.
func (r *Reader) Remaining() int { return len(r.b) - r.off }

// Done returns the sticky error, or ErrTrailing if bytes are left.
func (r *Reader) Done() error {
	if r.Err != nil {
		return r.Err
	}
	if r.off != len(r.b) {
		return ErrTrailing
	}
	return nil
}

// Bytes for an integer bound: the fixed length that holds [0, 2^bits).
func Bytes(bits int) int { return (bits + 7) / 8 }
