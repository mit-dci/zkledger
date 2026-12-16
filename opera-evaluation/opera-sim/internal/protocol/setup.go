package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"opera-sim/internal/bgn"
	"opera-sim/internal/codec"
	"opera-sim/internal/metrics"
	"opera-sim/internal/simnet"
	"opera-sim/internal/zk"
)

// Identity is a party's signing identity.
type Identity struct {
	ID   simnet.PartyID
	Pub  ed25519.PublicKey
	Priv ed25519.PrivateKey
}

// SellerKey is a seller's registered BGN key.
type SellerKey struct {
	SK        *bgn.SecretKey
	PK        *bgn.PublicKey
	Proof     *zk.KeyProof
	Valid     bool   // key-validity proof accepted by the auctioneer
	Reject    string // reason if not valid
	RegBytes  int
	KeyGen    time.Duration
	ProofGen  time.Duration
	ProofVer  time.Duration
	Precomp   time.Duration
	Corrupted string // A01/A02 injected at setup
}

// Setup is the per-restart state: identities and seller keys. It is
// reused by every auction of the restart (setup amortisation, E7.3).
type Setup struct {
	Bits    int
	Ids     map[simnet.PartyID]*Identity
	Keys    []*SellerKey
	Elapsed time.Duration // critical path (sellers in parallel)
}

// Pub returns the Ed25519 key of a party.
func (s *Setup) Pub(id simnet.PartyID) ed25519.PublicKey {
	if x := s.Ids[id]; x != nil {
		return x.Pub
	}
	return nil
}

func newIdentity(id simnet.PartyID) *Identity {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return &Identity{ID: id, Pub: pub, Priv: priv}
}

// SetupOptions controls key generation.
type SetupOptions struct {
	KeyCache string         // directory of cached keys ("" = fresh keys)
	Corrupt  map[int]string // seller index -> A01 / A02
	Sink     *metrics.Sink
	Labels   metrics.Labels
	Workers  int
}

// NewSetup creates identities and k seller keys with key-validity proofs,
// verified as the auctioneer would at registration. Spans setup.keygen,
// setup.keyproof_gen (seller) and setup.keyproof_verify (auctioneer) are
// recorded with auction = -1.
func NewSetup(cfg *Config, k int, opt SetupOptions) (*Setup, error) {
	st := &Setup{Bits: cfg.Bits, Ids: map[simnet.PartyID]*Identity{}}
	for _, id := range []simnet.PartyID{IDBuyer, IDAuctioneer, IDComparator} {
		st.Ids[id] = newIdentity(id)
	}
	for i := 0; i < k; i++ {
		st.Ids[SellerID(i)] = newIdentity(SellerID(i))
	}
	st.Keys = make([]*SellerKey, k)
	if cfg.Version.Family == FamV0 {
		for i := range st.Keys {
			st.Keys[i] = &SellerKey{Valid: true}
		}
		return st, nil
	}
	workers := opt.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	sem := make(chan struct{}, workers)
	errs := make([]error, k)
	var wg sync.WaitGroup
	for i := 0; i < k; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			st.Keys[i], errs[i] = makeSellerKey(cfg, i, opt)
		}(i)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	lab := opt.Labels
	lab.Auction = -1
	for i, key := range st.Keys {
		name := PartyName(SellerID(i))
		opt.Sink.Write(metrics.Row{Labels: lab, Party: name, Role: "seller", Kind: "span", Name: "setup.keygen", Wall: int64(key.KeyGen), CPUUser: int64(key.KeyGen)})
		opt.Sink.Write(metrics.Row{Labels: lab, Party: name, Role: "seller", Kind: "span", Name: "setup.keyproof_gen", Wall: int64(key.ProofGen), CPUUser: int64(key.ProofGen), BytesSent: int64(key.RegBytes)})
		opt.Sink.Write(metrics.Row{Labels: lab, Party: "auctioneer", Role: "auctioneer", Kind: "span", Name: "setup.keyproof_verify", Round: i, Wall: int64(key.ProofVer), CPUUser: int64(key.ProofVer), Note: key.Reject})
		opt.Sink.Write(metrics.Row{Labels: lab, Party: name, Role: "seller", Kind: "span", Name: "setup.precompute", Wall: int64(key.Precomp), CPUUser: int64(key.Precomp)})
		if t := key.KeyGen + key.ProofGen + key.Precomp; t > st.Elapsed {
			st.Elapsed = t
		}
	}
	var ver time.Duration
	for _, key := range st.Keys {
		ver += key.ProofVer
	}
	st.Elapsed += ver / time.Duration(maxInt(cfg.Cores, 1))
	opt.Sink.Write(metrics.Row{Labels: lab, Party: "auctioneer", Role: "auctioneer", Kind: "span", Name: "setup.session", Wall: int64(st.Elapsed), Note: "critical path: slowest seller + verification of all keys on the auctioneer's cores"})
	return st, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func makeSellerKey(cfg *Config, i int, opt SetupOptions) (*SellerKey, error) {
	key := &SellerKey{Corrupted: opt.Corrupt[i]}
	var sk *bgn.SecretKey
	var err error
	key.KeyGen = simnet.Measure(func() {
		switch key.Corrupted {
		case "A01": // modulus with a non-Blum prime: Π^mod must fail
			sk, err = nonBlumKey(cfg.Bits)
		default:
			sk, err = loadOrGenKey(cfg.Bits, i, opt.KeyCache)
		}
	})
	if err != nil {
		return nil, err
	}
	if key.Corrupted == "A02" { // Z2 is not e(g,g)^q1: the PoK must fail
		sk.PK.TamperZ2(sk.PK.ExpGT(new(big.Int).Add(sk.Q1, big.NewInt(1))))
	}
	key.SK, key.PK = sk, sk.PK
	ctx := keyCtx(SellerID(i), sk.PK)
	key.ProofGen = simnet.Measure(func() { key.Proof = zk.ProveKey(sk, ctx, nil) })
	var w codec.Writer
	w.Var(sk.PK.Marshal())
	key.Proof.Encode(&w, sk.PK)
	key.RegBytes = len(w.B)
	// Registration at the auctioneer: parse and verify.
	var verr error
	key.ProofVer = simnet.Measure(func() {
		r := codec.NewReader(w.B)
		pk2, e := bgn.UnmarshalPublicKey(r.Var(1 << 20))
		if e != nil {
			verr = e
			return
		}
		pf := zk.DecodeKeyProof(r, pk2)
		if e := r.Done(); e != nil {
			verr = e
			return
		}
		verr = zk.VerifyKey(pk2, keyCtx(SellerID(i), pk2), pf, nil)
	})
	key.Valid = verr == nil
	if verr != nil {
		key.Reject = verr.Error()
	}
	key.Precomp = simnet.Measure(func() {
		sk.PK.Precompute()
		sk.PK.BSGS(cfg.VBound())
		if cfg.Version.Family == FamV3 || cfg.Version.Family == FamV1 {
			sk.PK.BSGS(cfg.Br)
		}
	})
	return key, nil
}

func keyCtx(id simnet.PartyID, pk *bgn.PublicKey) []byte {
	return []byte(fmt.Sprintf("OPERA/keyreg/%d/%x", id, pk.N.Bytes()[:8]))
}

func nonBlumKey(bits int) (*bgn.SecretKey, error) {
	for {
		q1, err := rand.Prime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		if q1.Bit(1) != 0 { // want q1 = 1 mod 4
			continue
		}
		q2, err := bgn.BlumPrime(rand.Reader, bits/2)
		if err != nil {
			return nil, err
		}
		if new(big.Int).Mul(q1, q2).BitLen() != bits {
			continue
		}
		return bgn.KeyGenFromPrimes(q1, q2)
	}
}

// loadOrGenKey returns a cached key or generates (and caches) a fresh one.
func loadOrGenKey(bits, i int, dir string) (*bgn.SecretKey, error) {
	if dir == "" {
		return bgn.KeyGen(bits)
	}
	path := filepath.Join(dir, fmt.Sprintf("bgn-%d-%04d.key", bits, i))
	if b, err := os.ReadFile(path); err == nil {
		r := codec.NewReader(b)
		pk, err := bgn.UnmarshalPublicKey(r.Var(1 << 20))
		q1 := new(big.Int).SetBytes(r.Var(4096))
		q2 := new(big.Int).SetBytes(r.Var(4096))
		if err == nil && r.Done() == nil && new(big.Int).Mul(q1, q2).Cmp(pk.N) == 0 {
			return &bgn.SecretKey{PK: pk, Q1: q1, Q2: q2}, nil
		}
	}
	sk, err := bgn.KeyGen(bits)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err == nil {
		var w codec.Writer
		w.Var(sk.PK.Marshal())
		w.Var(sk.Q1.Bytes())
		w.Var(sk.Q2.Bytes())
		_ = os.WriteFile(path, w.B, 0o600)
	}
	return sk, nil
}
