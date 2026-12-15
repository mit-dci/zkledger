package protocol

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"opera-sim/internal/codec"
	"opera-sim/internal/simnet"
)

type buyer struct {
	*actor
}

func runBuyer(env *Env, a *simnet.Activity) {
	x := &buyer{actor: newActor(env, a, IDBuyer)}
	x.run(x.main)
}

func (x *buyer) main() {
	cfg := x.env.Cfg
	end := x.a.Span("auction.total", 0)
	var w codec.Writer
	w.Var(x.env.Pol.Encode())
	w.U64(uint64(x.a.Now() + cfg.OfferWindow))
	x.send(IDAuctioneer, MsgRequest, 0, w.B)
	f := anyOf(ofType(MsgCert, 0, IDAuctioneer), ofType(MsgAbort, 0), ofType(MsgComplaint, 0))
	for {
		e, err := x.recvW(f, x.env.bound)
		if err == simnet.ErrTimeout {
			x.abort("cert", "timeout (no certificate)", IDAuctioneer, 0)
		}
		if err != nil {
			panic(stopSignal{})
		}
		switch e.Type {
		case MsgAbort:
			h, body, err := Open(e.Data, x.env.Setup.Pub)
			if err != nil {
				continue
			}
			r := codec.NewReader(body)
			phase, check := string(r.Var(64)), string(r.Var(1024))
			blame := int(r.U16())
			r.U16()
			at := r.U64()
			if r.Done() != nil {
				continue
			}
			x.env.recordAbort(h.From, phase, check, blame, time.Duration(at))
			x.env.Sim.Stop(nil)
			return
		case MsgComplaint:
			var ok bool
			x.a.Compute("cert.complaint", 0, func() { ok = x.checkComplaint(e) })
			if ok {
				x.abort("admission", "dropped accepted offer", IDAuctioneer, 0)
			}
		case MsgCert:
			x.verifyCert(e)
			end()
			x.env.lock(func(r *Result) {
				if !r.Aborted {
					r.Completed = true
					r.Total = x.a.Now()
				}
			})
			x.env.Sim.Stop(nil)
			return
		}
	}
}

// checkComplaint verifies a seller's evidence that an acknowledged offer
// was left out of the admitted set (A22).
func (x *buyer) checkComplaint(e *simnet.Envelope) bool {
	h, body, err := Open(e.Data, x.env.Setup.Pub)
	if err != nil || SellerIndex(h.From) < 0 {
		return false
	}
	r := codec.NewReader(body)
	ackRaw, admRaw := r.Var(1<<16), r.Var(1<<24)
	if r.Done() != nil {
		return false
	}
	ha, ack, err := Open(ackRaw, x.env.Setup.Pub)
	if err != nil || ha.From != IDAuctioneer || ha.Type != MsgOfferAck || ha.To != h.From || ha.Sid != x.env.Sid {
		return false
	}
	hd, admBody, err := Open(admRaw, x.env.Setup.Pub)
	if err != nil || hd.From != IDAuctioneer || hd.Type != MsgAdmission || hd.Sid != x.env.Sid {
		return false
	}
	adm := DecodeAdmission(codec.NewReader(admBody), 1<<12)
	if adm == nil || !adm.VerifySig(x.env.Setup.Pub(IDAuctioneer)) {
		return false
	}
	for _, en := range adm.Entries {
		if int(en.Seller) == SellerIndex(h.From) || bytes.Equal(en.OfferHash[:], ack) {
			return false
		}
	}
	return true
}

// verifyCert runs auction.verify (receipt chain) and cert.verify.
func (x *buyer) verifyCert(e *simnet.Envelope) {
	cfg := x.env.Cfg
	var cert *Certificate
	var adm *Admission
	var receipts []*Receipt
	var winner int
	var final [32]byte
	dv := x.a.Compute("auction.verify", 0, func() {
		_, body := x.open(e, "cert")
		r := codec.NewReader(body)
		cert = DecodeCertificate(r, 1<<12)
		if cert == nil || r.Done() != nil {
			x.abort("cert", "certificate encoding", IDAuctioneer, 0)
		}
		adm = DecodeAdmission(codec.NewReader(cert.Admission), 1<<12)
		if adm == nil {
			x.abort("cert", "admission encoding", IDAuctioneer, 0)
		}
		receipts = make([]*Receipt, len(cert.Receipts))
		for n, raw := range cert.Receipts {
			rr := codec.NewReader(raw)
			receipts[n] = DecodeReceipt(rr)
			if receipts[n] == nil || rr.Done() != nil {
				x.abort("cert", "receipt encoding", IDAuctioneer, 0)
			}
		}
		if cfg.Version.Family != FamV0 {
			errs := make([]error, len(receipts))
			pub := x.env.Setup.Pub(IDComparator)
			x.a.Do(len(receipts), func(n int) { errs[n] = VerifyReceipt(receipts[n], pub, cfg.Width(), cfg.Version.Ideal, nil) })
			for _, err := range errs {
				if err != nil {
					x.abort("cert", err.Error(), IDAuctioneer, 0)
				}
			}
		}
		sigma := make([]int, len(adm.Sigma))
		for n, s := range adm.Sigma {
			sigma[n] = int(s)
		}
		var err error
		if cfg.Version.Family == FamV0 {
			winner = int(cert.Winner)
		} else if winner, final, err = CheckChain(cfg.Tournament, sigma, adm.Aid, receipts); err != nil {
			x.abort("cert", err.Error(), IDAuctioneer, 0)
		}
	})
	dc := x.a.Compute("cert.verify", 0, func() {
		if !cert.VerifySig(x.env.Setup.Pub(IDAuctioneer)) {
			x.abort("cert", "certificate signature", IDAuctioneer, 0)
		}
		if !adm.VerifySig(x.env.Setup.Pub(IDAuctioneer)) {
			x.abort("cert", "admission signature", IDAuctioneer, 0)
		}
		if adm.Sid != x.env.Sid || adm.R != x.env.R || adm.CAdm != CAdmOf(adm.Entries) || adm.Aid != AidOf(adm.Sid, adm.R, adm.CAdm) {
			x.abort("cert", "aid/c_adm", IDAuctioneer, 0)
		}
		if adm.Beacon != Beacon(x.env.Sid, x.env.R) {
			x.abort("cert", "beacon", IDAuctioneer, 0)
		}
		ids := make([]int, len(adm.Entries))
		for n, en := range adm.Entries {
			ids[n] = int(en.Seller)
			if en.PolicyDigest != x.env.PolDigest {
				x.abort("cert", "policy digest in offers", IDAuctioneer, 0)
			}
			pub := x.env.Setup.Pub(SellerID(int(en.Seller)))
			if pub == nil || !ed25519.Verify(pub, OfferStmt(adm.Sid, adm.R, en.Seller, en.PolicyDigest, en.OfferHash), en.StmtSig) {
				x.abort("cert", "offer statement signature", IDAuctioneer, 0)
			}
		}
		if int(adm.Acks) != len(adm.Entries) {
			x.abort("cert", "acknowledged offers not admitted", IDAuctioneer, 0)
		}
		sigma := Order(adm.Beacon, adm.Aid, ids)
		if len(sigma) != len(adm.Sigma) {
			x.abort("cert", "order not derived from the beacon", IDAuctioneer, 0)
		}
		for n := range sigma {
			if int(adm.Sigma[n]) != sigma[n] {
				x.abort("cert", "order not derived from the beacon", IDAuctioneer, 0)
			}
		}
		if len(ids) == 0 {
			winner = 0xffff
		}
		if int(cert.Winner) != winner || (cfg.Version.Family != FamV0 && cert.Final != final) {
			x.abort("cert", "winner does not follow from the receipts", IDAuctioneer, 0)
		}
	})
	x.env.lock(func(r *Result) {
		r.Verify, r.Cert = dv, dc
		if winner == 0xffff {
			r.Winner = -1
		} else {
			r.Winner = winner
		}
	})
}

// CheckChain verifies the tournament structure of the receipts: pairs
// follow σ and the outcomes, contexts chain, and the last link is final.
func CheckChain(kind string, sigma []int, aid [32]byte, rcs []*Receipt) (int, [32]byte, error) {
	prev := InitialLink(aid)
	if len(sigma) == 0 {
		return 0xffff, prev, nil
	}
	if len(rcs) != len(sigma)-1 {
		return 0, prev, fmt.Errorf("receipt count %d for %d sellers", len(rcs), len(sigma))
	}
	for _, rc := range rcs {
		if rc.Ctx.Aid != aid {
			return 0, prev, errors.New("receipt for another auction")
		}
	}
	pos := 0
	sched := NewSchedule(kind, sigma)
	for {
		batch := sched.Next()
		if len(batch) == 0 {
			break
		}
		links := make([][32]byte, len(batch))
		for n, m := range batch {
			rc := rcs[pos]
			pos++
			if int(rc.Ctx.T) != m.T || int(rc.Ctx.I) != m.I || int(rc.Ctx.J) != m.J {
				return 0, prev, fmt.Errorf("receipt of round %d does not match the schedule (wrong pair or order)", m.T)
			}
			if rc.Ctx.Prev != prev {
				return 0, prev, fmt.Errorf("receipt of round %d breaks the chain", m.T)
			}
			sched.Report(m, rc.Winner())
			links[n] = rc.Link
		}
		if kind == "LIN" {
			prev = links[0]
		} else {
			prev = LevelDigest(prev, links)
		}
	}
	return sched.Winner(), prev, nil
}
