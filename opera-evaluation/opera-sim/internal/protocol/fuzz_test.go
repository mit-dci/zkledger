package protocol

// Fuzz targets of E8.3. Run one at a time, for example
//
//	go test -run='^$' -fuzz=FuzzOpen -fuzztime=10m ./internal/protocol/
//
// Every decoder must reject malformed input with an error (no panic, no
// unbounded allocation), and what it accepts must re-encode to the same
// bytes (canonical encodings: no malleability of signed records).

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"opera-sim/internal/codec"
	"opera-sim/internal/simnet"
)

var fuzzKey = ed25519.NewKeyFromSeed(make([]byte, 32))

func fuzzPub(simnet.PartyID) ed25519.PublicKey { return fuzzKey.Public().(ed25519.PublicKey) }

func FuzzOpen(f *testing.F) {
	h := Header{Type: MsgOffer, From: 3, To: IDAuctioneer, Fn: 1, Round: 0}
	f.Add(Seal(h, []byte("body"), fuzzKey))
	f.Add(Seal(h, nil, fuzzKey))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, body, err := Open(b, fuzzPub)
		if err != nil {
			return
		}
		if again := Seal(h, body, fuzzKey); !bytes.Equal(again, b) {
			t.Fatalf("accepted a non-canonical message")
		}
	})
}

func sampleReceipt() *Receipt {
	rc := &Receipt{Ctx: RoundCtx{T: 2, I: 0, J: 1}, Gamma: 1, W: 16}
	rc.Link = LinkHash(&rc.Ctx, rc.StHash, rc.Gamma)
	rc.Sign(fuzzKey)
	return rc
}

func FuzzDecodeReceipt(f *testing.F) {
	f.Add(sampleReceipt().Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		r := codec.NewReader(b)
		rc := DecodeReceipt(r)
		if rc == nil || r.Done() != nil {
			return
		}
		if !bytes.Equal(rc.Encode(), b) {
			t.Fatalf("accepted a non-canonical receipt")
		}
	})
}

func FuzzDecodeAdmission(f *testing.F) {
	a := &Admission{R: 1, Entries: []OfferEntry{{Seller: 0}, {Seller: 1}}, Sigma: []uint16{1, 0}, Acks: 2}
	a.Sign(fuzzKey)
	f.Add(a.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		r := codec.NewReader(b)
		a := DecodeAdmission(r, 64)
		if a == nil || r.Done() != nil {
			return
		}
		if !bytes.Equal(a.Encode(), b) {
			t.Fatalf("accepted a non-canonical admission")
		}
	})
}

func FuzzDecodeCertificate(f *testing.F) {
	c := &Certificate{Admission: []byte{1, 2, 3}, Receipts: [][]byte{sampleReceipt().Encode()}, Winner: 1}
	c.Sign(fuzzKey)
	f.Add(c.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		r := codec.NewReader(b)
		c := DecodeCertificate(r, 64)
		if c == nil || r.Done() != nil {
			return
		}
		if !bytes.Equal(c.Encode(), b) {
			t.Fatalf("accepted a non-canonical certificate")
		}
	})
}

func FuzzDecodePolicy(f *testing.F) {
	p := &Policy{D: 2, W: []int64{3, 7}, M: []int64{10, 20}, Dir: []int8{1, -1}, Br: 170, Amax: 8, Emax: 8, Width: 32, Version: "V2-32", K: 4}
	f.Add(p.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := DecodePolicy(b)
		if err != nil {
			return
		}
		if !bytes.Equal(p.Encode(), b) {
			t.Fatalf("accepted a non-canonical policy")
		}
	})
}
