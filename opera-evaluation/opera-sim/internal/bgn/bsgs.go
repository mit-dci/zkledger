package bgn

import (
	"math"
	"math/big"

	"github.com/Nik-U/pbc"
)

// BSGSTable solves Z2^v = target for v in [0, Bound] by baby-step
// giant-step. The table depends only on the key and the bound, so it is
// built once per key at setup and reused in every round.
type BSGSTable struct {
	Bound int64
	M     int64 // baby steps; giant steps are ceil((Bound+1)/M)
	G     int64
	baby  map[string]int64
	giant *pbc.Element // Z2^{-M}
	pk    *PublicKey
}

// BSGS returns the (cached) table for the bound.
func (pk *PublicKey) BSGS(bound int64) *BSGSTable {
	pk.bsgsMu.Lock()
	defer pk.bsgsMu.Unlock()
	if t, ok := pk.bsgs[bound]; ok {
		return t
	}
	t := newBSGSTable(pk, bound)
	pk.bsgs[bound] = t
	return t
}

func newBSGSTable(pk *PublicKey, bound int64) *BSGSTable {
	if bound < 0 {
		bound = 0
	}
	m := int64(math.Ceil(math.Sqrt(float64(bound + 1))))
	if m < 1 {
		m = 1
	}
	g := (bound + m) / m // ceil((bound+1)/m)
	t := &BSGSTable{Bound: bound, M: m, G: g, baby: make(map[string]int64, m), pk: pk}
	cur := pk.NewGT().Set1()
	for j := int64(0); j < m; j++ {
		t.baby[string(cur.Bytes())] = j
		cur = pk.Mul(cur, pk.Z2)
	}
	t.giant = pk.Inv(pk.ExpZ2(big.NewInt(m)))
	return t
}

// Steps returns the number of group operations of a constant-time solve.
func (t *BSGSTable) Steps() int64 { return t.M + t.G }

// Solve returns v with Z2^v = target. With constTime it always performs
// all G giant steps and the same number of table look-ups, so that the
// running time does not depend on v (the early-exit variant returns at
// the first hit, which the timing audit E9.3 measures). steps is the
// number of giant steps taken.
func (t *BSGSTable) Solve(target *pbc.Element, constTime bool) (v int64, steps int64, ok bool) {
	cur := t.pk.NewGT().Set(target)
	found := int64(-1)
	for i := int64(0); i < t.G; i++ {
		steps++
		if j, hit := t.baby[string(cur.Bytes())]; hit && found < 0 {
			found = i*t.M + j
			if !constTime {
				break
			}
		}
		cur.Mul(cur, t.giant)
	}
	if found < 0 || found > t.Bound {
		return 0, steps, false
	}
	return found, steps, true
}
