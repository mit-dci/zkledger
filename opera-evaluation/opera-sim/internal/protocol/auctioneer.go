package protocol

import (
	"bytes"
	"crypto/ed25519"
	"sort"
	"time"

	"github.com/Nik-U/pbc"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/simnet"
	"opera-sim/internal/zk"
)

type offerRec struct {
	entry  OfferEntry
	cScore []byte // C_score encoding under the seller's key
	x      []int64
}

type auctioneer struct {
	*actor
	reqRaw   []byte
	valid    map[int]*offerRec
	strikes  map[int]int
	adm      *Admission
	admRaw   []byte
	sigma    []int
	receipts []*Receipt
	rcRaw    [][]byte
	winner   int
	final    [32]byte
}

func runAuctioneer(env *Env, a *simnet.Activity) {
	x := &auctioneer{actor: newActor(env, a, IDAuctioneer), valid: map[int]*offerRec{}, strikes: map[int]int{}}
	x.run(x.main)
}

func (x *auctioneer) main() {
	cfg := x.env.Cfg
	e := x.recv(ofType(MsgRequest, 0, IDBuyer), 0, IDBuyer, "offer", 0)
	x.open(e, "offer")
	x.reqRaw = e.Data
	endOffers := x.a.Span("auction.offers", 0)
	for n, i := range x.env.Invited {
		raw := x.reqRaw
		if x.env.Fault.Is(x.id, "A21") && n == 0 { // a different policy for one seller
			raw = append([]byte(nil), raw...)
			raw[headerLen+4+4+2+7] ^= 1 // low byte of the first weight
			x.env.markInjected(x.a.Now(), "policy changed for one seller")
		}
		var w codec.Writer
		w.Var(raw)
		x.send(SellerID(i), MsgCFO, 0, w.B)
	}
	deadline := x.a.Now() + cfg.OfferWindow
	for len(x.valid) < len(x.env.Invited) {
		left := deadline - x.a.Now()
		if left <= 0 {
			break
		}
		e, err := x.recvW(ofType(MsgOffer, 0), left)
		if err == simnet.ErrTimeout {
			break
		}
		if err != nil {
			panic(stopSignal{})
		}
		x.handleOffer(e)
	}
	// Offers already delivered when the set closed are still processed
	// (first-offer rule, flagging of late duplicates).
	for x.a.Pending(ofType(MsgOffer, 0).f) > 0 {
		e, err := x.recvW(ofType(MsgOffer, 0), time.Millisecond)
		if err != nil {
			break
		}
		x.handleOffer(e)
	}
	endOffers()
	x.env.lock(func(r *Result) { r.Offers = x.a.Now() })
	x.admit()
	t0 := x.a.Now()
	if cfg.Version.Family == FamV0 {
		x.tournamentV0()
	} else {
		x.tournament()
	}
	x.env.lock(func(r *Result) { r.Rounds = x.a.Now() - t0 })
	x.certificate()
}

// ---------------------------------------------------------------------
// Offers.

func (x *auctioneer) invited(i int) bool {
	for _, j := range x.env.Invited {
		if i == j {
			return true
		}
	}
	return false
}

func (x *auctioneer) handleOffer(e *simnet.Envelope) {
	cfg := x.env.Cfg
	i := SellerIndex(e.From)
	if i < 0 || !x.invited(i) {
		x.env.lock(func(r *Result) { r.Rejected++ })
		return
	}
	if _, dup := x.valid[i]; dup { // first-offer rule (A26)
		x.env.flag(i, "second offer (first-offer rule)", x.a.Now())
		return
	}
	if cfg.MaxStrikes > 0 && x.strikes[i] >= cfg.MaxStrikes {
		x.env.lock(func(r *Result) { r.Rejected++ })
		return
	}
	var rec *offerRec
	var reason string
	d := x.a.Compute("offer.verify", 0, func() { rec, reason = x.verifyOffer(e, i) })
	if reason != "" {
		x.strikes[i]++
		x.env.flag(i, reason, x.a.Now())
		x.env.lock(func(r *Result) { r.RejectCPU += d })
		return
	}
	x.valid[i] = rec
	x.send(e.From, MsgOfferAck, 0, rec.entry.OfferHash[:])
}

func (x *auctioneer) offerLen(pk *bgn.PublicKey) int {
	p := x.env.Pol
	if x.env.Cfg.Version.Family == FamV0 {
		return 32 + 16 + 8*p.D + SigLen
	}
	return 32 + 16 + p.D*pk.G1Len() + zk.OfferProofSize(pk, zkPolicy(p)) + SigLen
}

// verifyOffer returns the offer record or a rejection reason.
func (x *auctioneer) verifyOffer(e *simnet.Envelope, i int) (*offerRec, string) {
	cfg := x.env.Cfg
	pol := x.env.Pol
	h, body, err := Open(e.Data, x.env.Setup.Pub)
	if err != nil {
		return nil, "offer: decode/signature"
	}
	if h.From != e.From || h.Sid != x.env.Sid || h.Type != MsgOffer {
		return nil, "offer: header/session"
	}
	var pk *bgn.PublicKey
	if cfg.Version.Family != FamV0 {
		pk = x.env.Setup.Keys[i].PK
	}
	if len(body) < 48+SigLen {
		return nil, "offer: size"
	}
	var pd [32]byte
	var sid [16]byte
	copy(pd[:], body[:32])
	copy(sid[:], body[32:48])
	if cfg.PreCheck {
		// Cheap pre-checks before any group operation (griefing control).
		if pd != x.env.PolDigest {
			return nil, "offer: policy digest"
		}
		if sid != x.env.Sid {
			return nil, "offer: session tag"
		}
		if len(body) != x.offerLen(pk) {
			return nil, "offer: size"
		}
	}
	oh := Hash("OPERA/offer", body[:len(body)-SigLen])
	stmtSig := body[len(body)-SigLen:]
	if !ed25519.Verify(x.env.Setup.Pub(e.From), OfferStmt(x.env.Sid, x.env.R, uint16(i), pd, oh), stmtSig) {
		return nil, "offer: statement signature"
	}
	r := codec.NewReader(body[48 : len(body)-SigLen])
	rec := &offerRec{entry: OfferEntry{Seller: uint16(i), PolicyDigest: pd, OfferHash: oh, StmtSig: append([]byte(nil), stmtSig...)}}
	if cfg.Version.Family == FamV0 {
		rec.x = make([]int64, pol.D)
		for j := range rec.x {
			rec.x[j] = r.I64()
			if rec.x[j] < 0 || rec.x[j] > pol.M[j] {
				return nil, "offer: attribute range"
			}
		}
		if r.Done() != nil || pol.Score(rec.x) > pol.Br {
			return nil, "offer: score bound"
		}
		return rec, ""
	}
	raw := make([][]byte, pol.D)
	for j := range raw {
		raw[j] = r.Raw(pk.G1Len())
	}
	if r.Err != nil {
		return nil, "offer: size"
	}
	C := make([]*pbc.Element, pol.D)
	errs := make([]error, pol.D)
	x.a.Do(pol.D, func(j int) { C[j], errs[j] = pk.DecodeG1(raw[j], cfg.Member) })
	for _, err := range errs {
		if err != nil {
			return nil, "offer: group membership"
		}
	}
	zp := zkPolicy(pol)
	pf := zk.DecodeOfferProof(r, pk, zp, x.opts)
	if pf == nil || r.Done() != nil {
		return nil, "offer: proof encoding/membership"
	}
	if err := zk.VerifyOffer(pk, zp, C, offerCtx(x.env.Sid, x.env.R, i, pd), pf, x.opts); err != nil {
		return nil, "offer: " + err.Error()
	}
	cs := pk.EncodeG1(zk.ScoreCipher(pk, pol.W, C))
	rec.cScore = cs
	rec.entry.ScoreHash = Hash("OPERA/score", cs)
	return rec, ""
}

// ---------------------------------------------------------------------
// Admission.

func (x *auctioneer) admit() {
	f := x.env.Fault
	x.a.Compute("auction.admission", 0, func() {
		ids := make([]int, 0, len(x.valid))
		for i := range x.valid {
			ids = append(ids, i)
		}
		sort.Ints(ids)
		if f.Is(x.id, "A22") && len(ids) > 1 { // drop an acknowledged offer
			x.env.markInjected(x.a.Now(), "admission drops an accepted offer")
			ids = ids[1:]
		}
		entries := make([]OfferEntry, len(ids))
		for n, i := range ids {
			entries[n] = x.valid[i].entry
		}
		adm := &Admission{Sid: x.env.Sid, R: x.env.R, Entries: entries, Beacon: Beacon(x.env.Sid, x.env.R), Acks: uint16(len(x.valid))}
		adm.CAdm = CAdmOf(entries)
		adm.Aid = AidOf(x.env.Sid, x.env.R, adm.CAdm)
		sigma := Order(adm.Beacon, adm.Aid, ids)
		if f.Is(x.id, "A23") && len(sigma) > 1 { // order not derived from the beacon
			sigma[0], sigma[1] = sigma[1], sigma[0]
			x.env.markInjected(x.a.Now(), "order not from the beacon")
		}
		adm.Sigma = make([]uint16, len(sigma))
		for n, s := range sigma {
			adm.Sigma[n] = uint16(s)
		}
		adm.Sign(x.key)
		x.adm, x.sigma, x.admRaw = adm, sigma, adm.Encode()
	})
	x.env.lock(func(r *Result) {
		r.Sigma = append([]int(nil), x.sigma...)
		for _, e := range x.adm.Entries {
			r.Admitted = append(r.Admitted, int(e.Seller))
		}
	})
	for _, i := range x.env.Invited {
		x.send(SellerID(i), MsgAdmission, 0, x.admRaw)
	}
	x.send(IDComparator, MsgAdmission, 0, x.admRaw)
}

// ---------------------------------------------------------------------
// Tournament.

func (x *auctioneer) tournamentV0() {
	if len(x.sigma) == 0 {
		x.winner = -1
		return
	}
	score := func(i int) int64 { return x.env.Pol.Score(x.valid[i].x) }
	sched := NewSchedule(x.env.Cfg.Tournament, x.sigma)
	for {
		batch := sched.Next()
		if len(batch) == 0 {
			break
		}
		for _, m := range batch {
			var w int
			x.a.Compute("auction.round", m.T, func() {
				w = m.J
				if Beats(score(m.I), score(m.J), m.I, m.J) {
					w = m.I
				}
			})
			sched.Report(m, w)
			x.env.lock(func(r *Result) { r.Matches = append(r.Matches, m); r.Gammas = append(r.Gammas, w == m.I) })
		}
	}
	x.winner = sched.Winner()
}

// LevelDigest chains bracket levels: L_lvl = H(L_{lvl-1}, links of the level).
func LevelDigest(prev [32]byte, links [][32]byte) [32]byte {
	parts := [][]byte{prev[:]}
	for _, l := range links {
		l := l
		parts = append(parts, l[:])
	}
	return Hash("OPERA/level", parts...)
}

// InitialLink is ℓ_0 = H(aid).
func InitialLink(aid [32]byte) [32]byte { return Hash("OPERA/l0", aid[:]) }

func (x *auctioneer) tournament() {
	cfg := x.env.Cfg
	if len(x.sigma) == 0 {
		x.winner = -1
		x.final = InitialLink(x.adm.Aid) // no rounds: the chain is its initial link
		return
	}
	sched := NewSchedule(cfg.Tournament, x.sigma)
	prev := InitialLink(x.adm.Aid)
	f := x.env.Fault
	for {
		batch := sched.Next()
		if len(batch) == 0 {
			break
		}
		if f.Is(x.id, "A16") && cfg.Tournament == "LIN" && batch[0].T == 1 && len(x.sigma) > 2 {
			batch[0].J = x.sigma[2] // challenger taken out of σ order
			x.env.markInjected(x.a.Now(), "round order changed")
		}
		rcs := make([]*Receipt, len(batch))
		raws := make([][]byte, len(batch))
		if len(batch) == 1 {
			rcs[0], raws[0] = x.round(x.actor, batch[0], prev)
		} else {
			kids := make([]*simnet.Activity, len(batch))
			for n := range batch {
				n := n
				kids[n] = x.a.Fork(func(c *simnet.Activity) {
					cx := x.actor.child(c)
					cx.run(func() { rcs[n], raws[n] = x.round(cx, batch[n], prev) })
				})
			}
			x.a.Join(kids...)
			for _, rc := range rcs {
				if rc == nil { // a forked round aborted
					panic(stopSignal{})
				}
			}
		}
		links := make([][32]byte, len(batch))
		for n, m := range batch {
			sched.Report(m, rcs[n].Winner())
			links[n] = rcs[n].Link
			x.env.lock(func(r *Result) { r.Matches = append(r.Matches, m); r.Gammas = append(r.Gammas, rcs[n].Gamma == 1) })
		}
		x.receipts = append(x.receipts, rcs...)
		x.rcRaw = append(x.rcRaw, raws...)
		if cfg.Tournament == "LIN" {
			prev = rcs[0].Link
		} else {
			prev = LevelDigest(prev, links)
		}
	}
	x.winner = sched.Winner()
	x.final = prev
}

// round runs one comparison on the auctioneer's side.
func (x *auctioneer) round(ax *actor, m Match, prev [32]byte) (*Receipt, []byte) {
	cfg := x.env.Cfg
	a := ax.a
	t := m.T
	end := a.Span("auction.round", t)
	ctx := RoundCtx{Sid: x.env.Sid, R: x.env.R, Aid: x.adm.Aid, T: uint16(t), I: uint16(m.I), J: uint16(m.J), Prev: prev}
	var w codec.Writer
	w.Raw(ctx.Bytes())
	if cfg.Version.Family == FamV2 || cfg.Version.Family == FamV3 {
		w.Raw(x.valid[m.I].cScore)
		w.Raw(x.valid[m.J].cScore)
	}
	I, J := SellerID(m.I), SellerID(m.J)
	ax.send(I, MsgRoundStart, t, w.B)
	ax.send(J, MsgRoundStart, t, w.B)
	ax.send(IDComparator, MsgRoundStart, t, w.B)
	if cfg.Version.Family == FamV2 {
		x.relay(ax, t, I, J)
	}
	e := ax.recv(ofType(MsgReceipt, t, IDComparator), cfg.ReceiptTimeout(), IDComparator, "round", t)
	var rc *Receipt
	var rcBody []byte
	a.Compute("round.receipt_verify", t, func() {
		_, body := ax.open(e, "round")
		rcBody = body
		r := codec.NewReader(body)
		rc = DecodeReceipt(r)
		if rc == nil || r.Done() != nil {
			ax.abort("round", "receipt encoding", IDComparator, t)
		}
		if !bytes.Equal(rc.Ctx.Bytes(), ctx.Bytes()) {
			ax.abort("round", "receipt context", IDComparator, t)
		}
		if err := VerifyReceipt(rc, x.env.Setup.Pub(IDComparator), cfg.Width(), cfg.Version.Ideal, ax.opts); err != nil {
			ax.abort("round", err.Error(), IDComparator, t)
		}
	})
	if cfg.Version.Family == FamV2 { // phase check: nothing else may arrive for this round
		dup := func(e *simnet.Envelope) bool {
			return (e.Type == MsgToken || e.Type == MsgCrossKey) && (e.From == I || e.From == J) && e.Round == t
		}
		if a.Pending(dup) > 0 {
			e := ax.recv(want{f: dup, from: []simnet.PartyID{I, J}}, 0, IDAuctioneer, "round", t)
			ax.abort("round", "duplicated message", e.From, t)
		}
	}
	var res codec.Writer
	res.U8(rc.Gamma)
	res.U16(uint16(rc.Winner()))
	ax.send(I, MsgRoundResult, t, res.B)
	ax.send(J, MsgRoundResult, t, res.B)
	end()
	return rc, rcBody
}

// relay forwards the four round messages (tokens and cross-key messages
// of both sellers) as they arrive, after checking the sender's signature.
func (x *auctioneer) relay(ax *actor, t int, I, J simnet.PartyID) {
	cfg := x.env.Cfg
	need := map[[2]int]bool{{int(MsgToken), int(I)}: true, {int(MsgCrossKey), int(I)}: true, {int(MsgToken), int(J)}: true, {int(MsgCrossKey), int(J)}: true}
	filt := func(e *simnet.Envelope) bool {
		return (e.Type == MsgToken || e.Type == MsgCrossKey) && (e.From == I || e.From == J)
	}
	for len(need) > 0 {
		t0 := ax.a.Now()
		e, err := ax.a.Recv(filt, cfg.Timeout, I, J)
		if err == nil {
			ax.noteWait(ax.a.Now()-t0, cfg.Timeout)
		}
		if err == simnet.ErrTimeout {
			blame := I
			if !need[[2]int{int(MsgToken), int(I)}] && !need[[2]int{int(MsgCrossKey), int(I)}] {
				blame = J
			}
			ax.abort("round", "timeout", blame, t)
		}
		if err != nil {
			panic(stopSignal{})
		}
		if e.Round != t {
			ax.abort("round", "phase/round check "+TypeName(e.Type), e.From, t)
		}
		ax.open(e, "round")
		k := [2]int{int(e.Type), int(e.From)}
		if !need[k] {
			ax.abort("round", "duplicated message", e.From, t)
		}
		delete(need, k)
		opp := J
		if e.From == J {
			opp = I
		}
		ax.sendRaw(opp, e.Type, t, e.Data)
		if !cfg.Version.NoIn {
			ax.sendRaw(IDComparator, e.Type, t, e.Data)
		}
	}
}

// ---------------------------------------------------------------------
// Certificate.

func (x *auctioneer) certificate() {
	f := x.env.Fault
	var data []byte
	x.a.Compute("auction.cert", 0, func() {
		c := &Certificate{Admission: x.admRaw, Receipts: x.rcRaw, Final: x.final}
		if x.winner >= 0 {
			c.Winner = uint16(x.winner)
		} else {
			c.Winner = 0xffff
		}
		switch {
		case f.Is(x.id, "A13") && x.winner >= 0: // name the colluding seller
			for _, s := range x.sigma {
				if s != x.winner {
					c.Winner = uint16(s)
					break
				}
			}
			x.env.markInjected(x.a.Now(), "certificate names a false winner")
		case f.Is(x.id, "A14") && len(c.Receipts) > 0: // modify a receipt
			c.Receipts = append([][]byte(nil), c.Receipts...)
			rc := append([]byte(nil), c.Receipts[0]...)
			rc[roundCtxLen+32] ^= 1 // gamma
			c.Receipts[0] = rc
			x.env.markInjected(x.a.Now(), "receipt gamma modified")
		case f.Is(x.id, "A15") && len(c.Receipts) > 1: // receipt of a different pair
			c.Receipts = append([][]byte(nil), c.Receipts...)
			c.Receipts[0], c.Receipts[1] = c.Receipts[1], c.Receipts[0]
			x.env.markInjected(x.a.Now(), "receipt of a different pair")
		}
		c.Sign(x.key)
		if f.Is(x.id, "A25") { // altered after signing
			c.Winner ^= 1
			x.env.markInjected(x.a.Now(), "certificate altered after signing")
		}
		data = c.Encode()
	})
	x.env.lock(func(r *Result) { r.CertBytes = len(data) })
	x.send(IDBuyer, MsgCert, 0, data)
	for _, i := range x.env.Invited {
		x.send(SellerID(i), MsgDone, 0, nil)
	}
	x.send(IDComparator, MsgDone, 0, nil)
}
