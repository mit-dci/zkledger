package protocol

import (
	"bytes"
	"encoding/binary"
	"sort"
)

// Beacon returns the public randomness for a session (a stand-in for a
// public randomness beacon such as drand: every party can recompute it).
func Beacon(sid [16]byte, r uint32) [32]byte {
	var rb [4]byte
	binary.BigEndian.PutUint32(rb[:], r)
	return Hash("OPERA/beacon", sid[:], rb[:])
}

// Order returns σ: the admitted seller indices sorted by H(beacon, aid, i).
func Order(beacon, aid [32]byte, admitted []int) []int {
	type kv struct {
		h [32]byte
		i int
	}
	ks := make([]kv, len(admitted))
	for n, i := range admitted {
		var ib [4]byte
		binary.BigEndian.PutUint32(ib[:], uint32(i))
		ks[n] = kv{Hash("OPERA/order", beacon[:], aid[:], ib[:]), i}
	}
	sort.Slice(ks, func(a, b int) bool { return bytes.Compare(ks[a].h[:], ks[b].h[:]) < 0 })
	out := make([]int, len(ks))
	for n, x := range ks {
		out[n] = x.i
	}
	return out
}

// Beats reports whether a beats b (higher value; ties to the lower index).
func Beats(va, vb int64, a, b int) bool {
	if va != vb {
		return va > vb
	}
	return a < b
}

// TieOffset is t of χ: 0 when the winner has the lower index (v_w >= v_l
// suffices), 1 otherwise (v_w > v_l is required).
func TieOffset(winner, loser int) int64 {
	if winner < loser {
		return 0
	}
	return 1
}

// Match is one comparison. I is the left/champion side, J the right/challenger.
type Match struct {
	T     int // global round number, 1..k-1
	Level int // bracket level (LIN: equals T)
	I, J  int
}

// Schedule produces the matches of a tournament as outcomes become known.
type Schedule interface {
	// Next returns the next batch of matches that can run in parallel
	// (empty when done). It must be called after the previous batch's
	// winners were reported.
	Next() []Match
	Report(m Match, winner int)
	Winner() int
}

// NewSchedule returns the schedule for "LIN" or "BKT" over σ.
func NewSchedule(kind string, sigma []int) Schedule {
	if kind == "BKT" {
		return &bracket{alive: append([]int(nil), sigma...), won: map[int]int{}}
	}
	return &linear{sigma: sigma, champ: sigma[0]}
}

type linear struct {
	sigma []int
	champ int
	t     int
	busy  bool
}

func (l *linear) Next() []Match {
	if l.t+1 >= len(l.sigma) {
		return nil
	}
	return []Match{{T: l.t + 1, Level: l.t + 1, I: l.champ, J: l.sigma[l.t+1]}}
}

func (l *linear) Report(m Match, w int) { l.champ = w; l.t++ }
func (l *linear) Winner() int           { return l.champ }

type bracket struct {
	alive []int // participants of the current level, in σ order
	level int
	t     int
	cur   []Match
	won   map[int]int // round -> winner
}

func (b *bracket) complete() bool {
	for _, m := range b.cur {
		if _, ok := b.won[m.T]; !ok {
			return false
		}
	}
	return true
}

// advance moves to the next level: pair winners in order, then the bye.
func (b *bracket) advance() {
	next := make([]int, 0, (len(b.alive)+1)/2)
	for _, m := range b.cur {
		next = append(next, b.won[m.T])
	}
	if len(b.alive)%2 == 1 {
		next = append(next, b.alive[len(b.alive)-1])
	}
	b.alive, b.cur = next, nil
}

func (b *bracket) Next() []Match {
	if b.cur != nil {
		if !b.complete() {
			return nil
		}
		b.advance()
	}
	if len(b.alive) <= 1 {
		return nil
	}
	b.level++
	for i := 0; i+1 < len(b.alive); i += 2 {
		b.t++
		b.cur = append(b.cur, Match{T: b.t, Level: b.level, I: b.alive[i], J: b.alive[i+1]})
	}
	return append([]Match(nil), b.cur...)
}

func (b *bracket) Report(m Match, w int) { b.won[m.T] = w }

func (b *bracket) Winner() int {
	if b.cur != nil && b.complete() {
		b.advance()
	}
	if len(b.alive) == 1 {
		return b.alive[0]
	}
	return -1
}

// Reference runs a schedule in plaintext (ground truth, V0 and checks).
func Reference(kind string, sigma []int, score func(int) int64) (winner int, matches []Match, gammas []bool) {
	s := NewSchedule(kind, sigma)
	if len(sigma) == 1 {
		return sigma[0], nil, nil
	}
	for {
		batch := s.Next()
		if len(batch) == 0 {
			break
		}
		for _, m := range batch {
			iw := Beats(score(m.I), score(m.J), m.I, m.J)
			w := m.J
			if iw {
				w = m.I
			}
			matches = append(matches, m)
			gammas = append(gammas, iw)
			s.Report(m, w)
		}
	}
	return s.Winner(), matches, gammas
}
