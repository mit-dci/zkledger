// Package stats holds the estimators used by the evaluation: quantiles,
// bootstrap and Wilson intervals, the Kraskov–Stögbauer–Grassberger
// mutual-information estimator with a permutation test (E9.3), and a
// gradient-boosted-stumps classifier with cross-validated ROC AUC (E9.4).
package stats

import (
	"math"
	"math/rand"
	"sort"
)

// Mean returns the arithmetic mean (NaN for no data).
func Mean(x []float64) float64 {
	if len(x) == 0 {
		return math.NaN()
	}
	s := 0.0
	for _, v := range x {
		s += v
	}
	return s / float64(len(x))
}

// Std returns the sample standard deviation.
func Std(x []float64) float64 {
	if len(x) < 2 {
		return 0
	}
	m := Mean(x)
	s := 0.0
	for _, v := range x {
		s += (v - m) * (v - m)
	}
	return math.Sqrt(s / float64(len(x)-1))
}

// Quantile returns the q-quantile with linear interpolation (type 7).
func Quantile(x []float64, q float64) float64 {
	if len(x) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), x...)
	sort.Float64s(s)
	h := q * float64(len(s)-1)
	lo := int(math.Floor(h))
	hi := int(math.Ceil(h))
	return s[lo] + (h-float64(lo))*(s[hi]-s[lo])
}

// Median returns the 0.5-quantile.
func Median(x []float64) float64 { return Quantile(x, 0.5) }

// BootstrapCI returns a percentile bootstrap interval of stat.
func BootstrapCI(x []float64, stat func([]float64) float64, b int, alpha float64, rng *rand.Rand) (float64, float64) {
	if len(x) == 0 {
		return math.NaN(), math.NaN()
	}
	vals := make([]float64, b)
	s := make([]float64, len(x))
	for i := range vals {
		for j := range s {
			s[j] = x[rng.Intn(len(x))]
		}
		vals[i] = stat(s)
	}
	return Quantile(vals, alpha/2), Quantile(vals, 1-alpha/2)
}

// Wilson returns the Wilson score interval of a proportion.
func Wilson(succ, n int, z float64) (float64, float64) {
	if n == 0 {
		return math.NaN(), math.NaN()
	}
	p := float64(succ) / float64(n)
	nn := float64(n)
	d := 1 + z*z/nn
	c := (p + z*z/(2*nn)) / d
	h := z * math.Sqrt(p*(1-p)/nn+z*z/(4*nn*nn)) / d
	return math.Max(0, c-h), math.Min(1, c+h)
}

// Pearson returns the correlation coefficient.
func Pearson(x, y []float64) float64 {
	mx, my := Mean(x), Mean(y)
	var sxy, sxx, syy float64
	for i := range x {
		sxy += (x[i] - mx) * (y[i] - my)
		sxx += (x[i] - mx) * (x[i] - mx)
		syy += (y[i] - my) * (y[i] - my)
	}
	if sxx == 0 || syy == 0 {
		return 0
	}
	return sxy / math.Sqrt(sxx*syy)
}

// Digamma returns ψ(x) for x > 0.
func Digamma(x float64) float64 {
	r := 0.0
	for x < 6 {
		r -= 1 / x
		x++
	}
	f := 1 / (x * x)
	return r + math.Log(x) - 0.5/x - f*(1.0/12-f*(1.0/120-f*(1.0/252-f*(1.0/240-f/132))))
}

// KSG estimates I(X;Y) in bits for scalar samples with the first
// Kraskov–Stögbauer–Grassberger estimator (k nearest neighbours, max
// norm). Ties are broken by a tiny deterministic jitter, as recommended
// for discrete-valued data. O(n²).
func KSG(x, y []float64, k int, rng *rand.Rand) float64 {
	n := len(x)
	if n <= k {
		return 0
	}
	xs, ys := jitter(x, rng), jitter(y, rng)
	dist := make([]float64, n)
	sum := 0.0
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			dist[j] = math.Max(math.Abs(xs[i]-xs[j]), math.Abs(ys[i]-ys[j]))
		}
		dist[i] = math.Inf(1)
		eps := kth(dist, k)
		nx, ny := 0, 0
		for j := 0; j < n; j++ {
			if j == i {
				continue
			}
			if math.Abs(xs[i]-xs[j]) < eps {
				nx++
			}
			if math.Abs(ys[i]-ys[j]) < eps {
				ny++
			}
		}
		sum += Digamma(float64(nx+1)) + Digamma(float64(ny+1))
	}
	mi := Digamma(float64(k)) + Digamma(float64(n)) - sum/float64(n)
	if mi < 0 {
		mi = 0
	}
	return mi / math.Ln2
}

func kth(d []float64, k int) float64 {
	c := append([]float64(nil), d...)
	sort.Float64s(c)
	return c[k-1]
}

// jitter standardises a sample and adds noise of 1e-10 of its scale.
func jitter(x []float64, rng *rand.Rand) []float64 {
	m, s := Mean(x), Std(x)
	if s == 0 {
		s = 1
	}
	out := make([]float64, len(x))
	for i, v := range x {
		out[i] = (v-m)/s + 1e-10*rng.NormFloat64()
	}
	return out
}

// PermutationP returns the permutation p-value of stat(x, y) against
// b random permutations of y (one-sided, larger is more extreme).
func PermutationP(x, y []float64, stat func(x, y []float64) float64, b int, rng *rand.Rand) (obs, p float64) {
	obs = stat(x, y)
	perm := append([]float64(nil), y...)
	ge := 0
	for i := 0; i < b; i++ {
		rng.Shuffle(len(perm), func(a, c int) { perm[a], perm[c] = perm[c], perm[a] })
		if stat(x, perm) >= obs {
			ge++
		}
	}
	return obs, float64(ge+1) / float64(b+1)
}

// AUC returns the ROC AUC of scores for binary labels (Mann–Whitney).
func AUC(score []float64, label []int) float64 {
	type sl struct {
		s float64
		l int
	}
	v := make([]sl, len(score))
	for i := range v {
		v[i] = sl{score[i], label[i]}
	}
	sort.Slice(v, func(a, b int) bool { return v[a].s < v[b].s })
	var pos, neg, rankSum float64
	for i := 0; i < len(v); {
		j := i
		for j < len(v) && v[j].s == v[i].s {
			j++
		}
		r := float64(i+j+1) / 2 // average rank (1-based)
		for k := i; k < j; k++ {
			if v[k].l == 1 {
				rankSum += r
				pos++
			} else {
				neg++
			}
		}
		i = j
	}
	if pos == 0 || neg == 0 {
		return math.NaN()
	}
	return (rankSum - pos*(pos+1)/2) / (pos * neg)
}

// stump is a depth-one regression tree.
type stump struct {
	f      int
	thr    float64
	lo, hi float64
}

// Booster is gradient boosting with logistic loss and stumps.
type Booster struct {
	base   float64
	rate   float64
	stumps []stump
}

// FitBooster trains on rows X with labels y in {0,1}.
func FitBooster(X [][]float64, y []int, rounds int, rate float64) *Booster {
	n := len(X)
	b := &Booster{rate: rate}
	p1 := 0.0
	for _, v := range y {
		p1 += float64(v)
	}
	p1 = (p1 + 1) / (float64(n) + 2)
	b.base = math.Log(p1 / (1 - p1))
	F := make([]float64, n)
	for i := range F {
		F[i] = b.base
	}
	if n == 0 {
		return b
	}
	d := len(X[0])
	idx := make([][]int, d) // rows sorted by each feature
	for f := 0; f < d; f++ {
		idx[f] = make([]int, n)
		for i := range idx[f] {
			idx[f][i] = i
		}
		sort.Slice(idx[f], func(a, c int) bool { return X[idx[f][a]][f] < X[idx[f][c]][f] })
	}
	g := make([]float64, n)
	h := make([]float64, n)
	for it := 0; it < rounds; it++ {
		var G, H float64
		for i := 0; i < n; i++ {
			p := 1 / (1 + math.Exp(-F[i]))
			g[i] = float64(y[i]) - p
			h[i] = math.Max(p*(1-p), 1e-6)
			G += g[i]
			H += h[i]
		}
		best, bestGain := stump{f: -1}, 0.0
		for f := 0; f < d; f++ {
			var gl, hl float64
			for k := 0; k < n-1; k++ {
				i := idx[f][k]
				gl += g[i]
				hl += h[i]
				if X[idx[f][k+1]][f] == X[i][f] {
					continue
				}
				gr, hr := G-gl, H-hl
				gain := gl*gl/hl + gr*gr/hr - G*G/H
				if gain > bestGain {
					bestGain = gain
					best = stump{f: f, thr: (X[i][f] + X[idx[f][k+1]][f]) / 2, lo: gl / hl, hi: gr / hr}
				}
			}
		}
		if best.f < 0 {
			break
		}
		b.stumps = append(b.stumps, best)
		for i := 0; i < n; i++ {
			F[i] += rate * best.eval(X[i])
		}
	}
	return b
}

func (s stump) eval(x []float64) float64 {
	if x[s.f] <= s.thr {
		return s.lo
	}
	return s.hi
}

// Score returns the log-odds of class 1.
func (b *Booster) Score(x []float64) float64 {
	F := b.base
	for _, s := range b.stumps {
		F += b.rate * s.eval(x)
	}
	return F
}

// CrossValAUC returns the out-of-fold AUC of a booster over k folds, and
// a bootstrap 95% interval of the AUC over the out-of-fold scores.
func CrossValAUC(X [][]float64, y []int, folds, rounds int, rate float64, rng *rand.Rand) (auc, lo, hi float64) {
	n := len(X)
	fold := stratifiedFolds(y, folds, rng)
	score := outOfFold(X, y, fold, folds, rounds, rate)
	auc = AUC(score, y)
	vals := make([]float64, 200)
	s := make([]float64, n)
	l := make([]int, n)
	for b := range vals {
		for j := 0; j < n; j++ {
			i := rng.Intn(n)
			s[j], l[j] = score[i], y[i]
		}
		vals[b] = AUC(s, l)
	}
	return auc, Quantile(vals, 0.025), Quantile(vals, 0.975)
}

// stratifiedFolds assigns every sample a fold so that each fold holds the
// same share of each class (unstratified folds bias a pooled out-of-fold
// AUC below 0.5 when there is no signal).
func stratifiedFolds(y []int, folds int, rng *rand.Rand) []int {
	fold := make([]int, len(y))
	byClass := map[int][]int{}
	for i, c := range y {
		byClass[c] = append(byClass[c], i)
	}
	classes := make([]int, 0, len(byClass))
	for c := range byClass {
		classes = append(classes, c)
	}
	sort.Ints(classes)
	next := 0
	for _, c := range classes {
		idx := byClass[c]
		rng.Shuffle(len(idx), func(a, b int) { idx[a], idx[b] = idx[b], idx[a] })
		for _, i := range idx {
			fold[i] = next % folds
			next++
		}
	}
	return fold
}

func outOfFold(X [][]float64, y []int, fold []int, folds, rounds int, rate float64) []float64 {
	score := make([]float64, len(X))
	for f := 0; f < folds; f++ {
		var trX [][]float64
		var trY []int
		for i := range X {
			if fold[i] != f {
				trX = append(trX, X[i])
				trY = append(trY, y[i])
			}
		}
		m := FitBooster(trX, trY, rounds, rate)
		for i := range X {
			if fold[i] == f {
				score[i] = m.Score(X[i])
			}
		}
	}
	return score
}

// PermutationAUCp is the two-sided permutation p-value of an out-of-fold
// AUC: the share of label permutations whose cross-validated AUC is at least
// as far from 0.5 as the observed one.
func PermutationAUCp(X [][]float64, y []int, auc float64, folds, rounds int, rate float64, perms int, rng *rand.Rand) float64 {
	d := math.Abs(auc - 0.5)
	yp := append([]int(nil), y...)
	hit := 0
	for p := 0; p < perms; p++ {
		rng.Shuffle(len(yp), func(a, b int) { yp[a], yp[b] = yp[b], yp[a] })
		fold := stratifiedFolds(yp, folds, rng)
		if math.Abs(AUC(outOfFold(X, yp, fold, folds, rounds, rate), yp)-0.5) >= d-1e-12 {
			hit++
		}
	}
	return float64(hit+1) / float64(perms+1)
}

// OLS fits y ≈ X·β by least squares (normal equations, partial pivoting)
// and returns β and the coefficient of determination R².
func OLS(X [][]float64, y []float64) ([]float64, float64) {
	if len(X) == 0 {
		return nil, math.NaN()
	}
	p := len(X[0])
	A := make([][]float64, p)
	for i := range A {
		A[i] = make([]float64, p+1)
	}
	for r, x := range X {
		for i := 0; i < p; i++ {
			for j := 0; j < p; j++ {
				A[i][j] += x[i] * x[j]
			}
			A[i][p] += x[i] * y[r]
		}
	}
	for c := 0; c < p; c++ {
		piv := c
		for r := c + 1; r < p; r++ {
			if math.Abs(A[r][c]) > math.Abs(A[piv][c]) {
				piv = r
			}
		}
		A[c], A[piv] = A[piv], A[c]
		if math.Abs(A[c][c]) < 1e-300 {
			return nil, math.NaN()
		}
		for r := 0; r < p; r++ {
			if r == c {
				continue
			}
			f := A[r][c] / A[c][c]
			for j := c; j <= p; j++ {
				A[r][j] -= f * A[c][j]
			}
		}
	}
	beta := make([]float64, p)
	for i := range beta {
		beta[i] = A[i][p] / A[i][i]
	}
	my := Mean(y)
	var ssr, sst float64
	for r, x := range X {
		f := 0.0
		for i := range beta {
			f += beta[i] * x[i]
		}
		ssr += (y[r] - f) * (y[r] - f)
		sst += (y[r] - my) * (y[r] - my)
	}
	r2 := math.NaN()
	if sst > 0 {
		r2 = 1 - ssr/sst
	}
	return beta, r2
}
