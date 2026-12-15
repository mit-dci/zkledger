// Package workload generates buyer policies and seller attribute vectors
// for the workload classes of Section 7.1.3: uniform, normal, skewed
// (Zipf s=1.2), clustered (scores within ±1%), correlated (Gaussian
// copula, ρ=0.5), trace-derived (from a user-supplied CSV), and the
// random-policy and boundary classes of RQ1.
package workload

import (
	"encoding/csv"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"sort"
	"strconv"
)

// Policy is the integer policy: weights, attribute bounds and directions.
type Policy struct {
	W, M []int64
	Dir  []int8
	Br   int64
}

// MakePolicy builds a policy with d attributes and score bound br.
// Weights are uniform in [1,wmax]; every attribute bound is
// M = floor(br / sum W), so sum W_j M_j <= br and every vector of in-range
// attributes is a valid offer. slack > 1 enlarges M (used by A04, where
// in-range attributes can exceed the score bound).
func MakePolicy(rng *rand.Rand, d int, br int64, wmax int64, slack float64) (*Policy, error) {
	if d < 1 {
		return nil, errors.New("workload: d < 1")
	}
	p := &Policy{W: make([]int64, d), M: make([]int64, d), Dir: make([]int8, d), Br: br}
	sum := int64(0)
	for j := range p.W {
		p.W[j] = 1 + rng.Int63n(wmax)
		sum += p.W[j]
	}
	if sum > br { // fall back to unit weights for tiny score bounds
		for j := range p.W {
			p.W[j] = 1
		}
		sum = int64(d)
	}
	if sum > br {
		return nil, fmt.Errorf("workload: B_r=%d too small for d=%d", br, d)
	}
	m := br / sum
	if slack > 1 {
		m = int64(math.Ceil(float64(br) * slack / float64(sum)))
	}
	for j := range p.M {
		p.M[j] = m
		if rng.Intn(2) == 0 {
			p.Dir[j] = 1
		} else {
			p.Dir[j] = -1
		}
	}
	return p, nil
}

// RandomPolicy draws d in [1,20], weights in [1,10] and per-attribute
// bounds, for E1.1. The returned d may differ from the configuration.
func RandomPolicy(rng *rand.Rand, br int64) *Policy {
	for {
		d := 1 + rng.Intn(20)
		p := &Policy{W: make([]int64, d), M: make([]int64, d), Dir: make([]int8, d), Br: br}
		sum := int64(0)
		for j := 0; j < d; j++ {
			p.W[j] = 1 + rng.Int63n(10)
			sum += p.W[j]
		}
		if sum > br {
			continue
		}
		// Random bounds whose weighted sum stays within br.
		budget := br
		for j := 0; j < d; j++ {
			left := int64(0)
			for k := j + 1; k < d; k++ {
				left += p.W[k]
			}
			maxM := (budget - left) / p.W[j]
			if maxM < 1 {
				maxM = 1
			}
			p.M[j] = 1 + rng.Int63n(maxM)
			budget -= p.W[j] * p.M[j]
			if rng.Intn(2) == 0 {
				p.Dir[j] = 1
			} else {
				p.Dir[j] = -1
			}
		}
		return p
	}
}

// Generator produces attribute vectors (already normalised to [0, M_j]).
type Generator struct {
	Class string
	rng   *rand.Rand
	pol   *Policy
	base  []float64 // clustered centre
	trace [][]float64
	tmin  []float64
	tmax  []float64
}

// NewGenerator returns a generator for the class.
func NewGenerator(class string, pol *Policy, rng *rand.Rand, traceCSV string) (*Generator, error) {
	g := &Generator{Class: class, rng: rng, pol: pol}
	switch class {
	case "uniform", "normal", "skewed", "correlated", "random-policy", "boundary":
	case "clustered":
		g.base = make([]float64, len(pol.M))
		for j := range g.base {
			g.base[j] = 0.2 + 0.6*rng.Float64()
		}
	case "trace":
		if traceCSV == "" {
			return nil, errors.New("workload trace: pass --trace <csv> with one column per attribute (raw values)")
		}
		if err := g.loadTrace(traceCSV); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown workload %q", class)
	}
	return g, nil
}

func (g *Generator) loadTrace(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return err
	}
	d := len(g.pol.M)
	for i, row := range rows {
		vals := make([]float64, 0, d)
		ok := true
		for j := 0; j < d && j < len(row); j++ {
			v, err := strconv.ParseFloat(row[j], 64)
			if err != nil {
				ok = false
				break
			}
			vals = append(vals, v)
		}
		if !ok || len(vals) != d {
			if i == 0 {
				continue // header
			}
			return fmt.Errorf("trace row %d: need %d numeric columns", i+1, d)
		}
		g.trace = append(g.trace, vals)
	}
	if len(g.trace) == 0 {
		return errors.New("trace: no rows")
	}
	g.tmin, g.tmax = make([]float64, d), make([]float64, d)
	for j := 0; j < d; j++ {
		g.tmin[j], g.tmax[j] = math.Inf(1), math.Inf(-1)
		for _, r := range g.trace {
			g.tmin[j] = math.Min(g.tmin[j], r[j])
			g.tmax[j] = math.Max(g.tmax[j], r[j])
		}
	}
	return nil
}

// quant maps u in [0,1] to an integer in [0,M] (rounding).
func quant(u float64, M int64) int64 {
	u = math.Min(1, math.Max(0, u))
	return int64(math.Round(u * float64(M)))
}

// Normalize applies the policy map of Eq. (5) to a raw value in [lo,hi].
func Normalize(raw, lo, hi float64, dir int8, M int64) int64 {
	if hi <= lo {
		return M
	}
	u := (raw - lo) / (hi - lo)
	if dir < 0 {
		u = 1 - u
	}
	return quant(u, M)
}

// Next returns one attribute vector.
func (g *Generator) Next() []int64 {
	d := len(g.pol.M)
	x := make([]int64, d)
	switch g.Class {
	case "uniform", "random-policy":
		for j := range x {
			x[j] = g.rng.Int63n(g.pol.M[j] + 1)
		}
	case "normal":
		for j := range x {
			x[j] = quant(0.5+g.rng.NormFloat64()/6, g.pol.M[j])
		}
	case "skewed":
		for j := range x {
			x[j] = g.zipf(g.pol.M[j])
		}
	case "clustered":
		for j := range x {
			x[j] = quant(g.base[j]*(1+0.01*(2*g.rng.Float64()-1)), g.pol.M[j])
		}
	case "correlated":
		// Equicorrelated Gaussian copula with ρ=0.5.
		z0 := g.rng.NormFloat64()
		for j := range x {
			z := math.Sqrt(0.5)*z0 + math.Sqrt(0.5)*g.rng.NormFloat64()
			x[j] = quant(normCDF(z), g.pol.M[j])
		}
	case "trace":
		r := g.trace[g.rng.Intn(len(g.trace))]
		for j := range x {
			x[j] = Normalize(r[j], g.tmin[j], g.tmax[j], g.pol.Dir[j], g.pol.M[j])
		}
	case "boundary":
		switch g.rng.Intn(4) {
		case 0: // S = 0
		case 1: // all at the bound (S = sum W M, the largest valid score)
			copy(x, g.pol.M)
		default:
			for j := range x {
				x[j] = g.pol.M[j] * int64(g.rng.Intn(2))
			}
		}
	}
	return x
}

// zipf draws x in [0,M] with P(rank r) ∝ (r+1)^-1.2, rank 0 = best value.
func (g *Generator) zipf(M int64) int64 {
	n := M + 1
	// Inverse-CDF on the fly (n is small: M <= a few thousand).
	total := 0.0
	for r := int64(0); r < n; r++ {
		total += math.Pow(float64(r+1), -1.2)
	}
	u := g.rng.Float64() * total
	acc := 0.0
	for r := int64(0); r < n; r++ {
		acc += math.Pow(float64(r+1), -1.2)
		if u <= acc {
			return M - r
		}
	}
	return 0
}

func normCDF(z float64) float64 { return 0.5 * math.Erfc(-z/math.Sqrt2) }

// Sellers returns k attribute vectors. "clustered" and "boundary" add
// all-equal score cases with some probability, which exercises the tie rule.
func (g *Generator) Sellers(k int) [][]int64 {
	out := make([][]int64, k)
	for i := range out {
		out[i] = g.Next()
	}
	if g.Class == "boundary" && k > 1 && g.rng.Intn(4) == 0 {
		for i := 1; i < k; i++ {
			out[i] = append([]int64(nil), out[0]...)
		}
	}
	return out
}

// Winner returns the index of the maximum score, ties to the lowest index.
func Winner(scores []int64) int {
	best := 0
	for i, s := range scores {
		if s > scores[best] {
			best = i
		}
	}
	return best
}

// Ranks returns the indices sorted by decreasing score (ties by index).
func Ranks(scores []int64) []int {
	idx := make([]int, len(scores))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return scores[idx[a]] > scores[idx[b]] })
	return idx
}
