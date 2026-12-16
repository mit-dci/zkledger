package stats

import (
	"math"
	"math/rand"
	"testing"
)

func TestKSG(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	n := 1000
	x, y, z := make([]float64, n), make([]float64, n), make([]float64, n)
	for i := 0; i < n; i++ {
		x[i] = rng.NormFloat64()
		y[i] = x[i] + 0.5*rng.NormFloat64() // ρ = 1/sqrt(1.25)
		z[i] = rng.NormFloat64()
	}
	// I = -0.5 log2(1-ρ²) = 0.5 log2(5) ≈ 1.16 bits
	got := KSG(x, y, 3, rng)
	want := 0.5 * math.Log2(5)
	if math.Abs(got-want) > 0.12 {
		t.Fatalf("KSG correlated = %.3f bits, want %.3f", got, want)
	}
	if ind := KSG(x, z, 3, rng); ind > 0.05 {
		t.Fatalf("KSG independent = %.3f bits", ind)
	}
}

func TestBoosterAUC(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	n := 600
	X := make([][]float64, n)
	y := make([]int, n)
	Xn := make([][]float64, n)
	for i := range X {
		y[i] = i % 2
		X[i] = []float64{rng.NormFloat64() + float64(y[i]), rng.NormFloat64()}
		Xn[i] = []float64{rng.NormFloat64(), rng.NormFloat64()}
	}
	auc, lo, hi := CrossValAUC(X, y, 5, 50, 0.3, rng)
	if auc < 0.70 || lo > auc || hi < auc {
		t.Fatalf("separable AUC %.3f [%.3f, %.3f]", auc, lo, hi)
	}
	auc, lo, hi = CrossValAUC(Xn, y, 5, 50, 0.3, rng)
	if lo > 0.5 || hi < 0.5 {
		t.Fatalf("noise AUC %.3f [%.3f, %.3f] excludes 0.5", auc, lo, hi)
	}
}

func TestQuantileWilson(t *testing.T) {
	if q := Quantile([]float64{1, 2, 3, 4}, 0.5); q != 2.5 {
		t.Fatal(q)
	}
	lo, hi := Wilson(50, 50, 1.96)
	if hi != 1 || lo < 0.9 {
		t.Fatal(lo, hi)
	}
}

func TestOLS(t *testing.T) {
	var X [][]float64
	var y []float64
	for k := 1; k <= 5; k++ {
		for _, r := range []float64{0.001, 0.05} {
			X = append(X, []float64{1, float64(k), r, r * float64(k-1)})
			y = append(y, 2+0.5*float64(k)+r*(4+3.5*float64(k-1)))
		}
	}
	b, r2 := OLS(X, y)
	want := []float64{2, 0.5, 4, 3.5}
	for i := range want {
		if math.Abs(b[i]-want[i]) > 1e-6 {
			t.Fatalf("beta=%v", b)
		}
	}
	if math.Abs(r2-1) > 1e-9 {
		t.Fatalf("r2=%v", r2)
	}
}
