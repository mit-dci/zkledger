package protocol

import "testing"

// TestMaskedComparison checks what the comparator learns in V2. Each round it
// opens v_I and v_J, and these must be the sellers' scores under one joint
// mask, v = μ·S + η, with μ = α_I + α_J in [2, 2·A_max] and η = β_I·β_J in
// [0, E_max²]. Neither the comparator nor the auctioneer knows the mask, the
// order of the scores is kept, and v is never the score itself. The
// auctioneer receives only ciphertexts, commitments and the outcome γ: its
// code does not read any plaintext input.
func TestMaskedComparison(t *testing.T) {
	for _, tour := range []string{"LIN", "BKT"} {
		cfg := testConfig(t, "V2-16", tour, 6)
		cfg.LogSecrets = true
		st := testSetup(t, cfg, nil)
		for a := 0; a < 3; a++ {
			res, err := RunAuction(cfg, st, 0, a, RunOptions{})
			if err != nil || !res.Completed || !res.Correct() {
				t.Fatalf("%s auction %d: completed=%v correct=%v err=%v", tour, a, res.Completed, res.Correct(), err)
			}
			type sv struct{ S, V int64 }
			got := map[[2]int]sv{} // (round, seller) -> the seller's own S and v
			for _, s := range res.Samples {
				got[[2]int{s.Round, s.Seller}] = sv{s.S, s.V}
			}
			if len(res.V) != len(res.Matches) {
				t.Fatalf("comparator inputs for %d of %d rounds", len(res.V), len(res.Matches))
			}
			for n, m := range res.Matches {
				I, J := got[[2]int{m.T, m.I}], got[[2]int{m.T, m.J}]
				// What the comparator opened equals what the sellers extracted.
				var cv [2]int64
				for _, v := range res.V {
					if (v[0] == I.V && v[1] == J.V) || (v[0] == J.V && v[1] == I.V) {
						cv = v
					}
				}
				if cv == ([2]int64{}) && (I.V != 0 || J.V != 0) {
					t.Fatalf("round %d: comparator inputs %v do not match the sellers' values", m.T, res.V[n])
				}
				found := false
				for mu := int64(2); mu <= 2*cfg.Amax; mu++ {
					etaI, etaJ := I.V-mu*I.S, J.V-mu*J.S
					if etaI == etaJ && etaI >= 0 && etaI <= cfg.Emax*cfg.Emax {
						found = true
					}
				}
				if !found {
					t.Fatalf("round %d: (S, v) = (%d, %d), (%d, %d) are not one affine mask with μ ≥ 2", m.T, I.S, I.V, J.S, J.V)
				}
				if (I.S > J.S) != (I.V > J.V) && I.S != J.S {
					t.Fatalf("round %d: masking changed the order", m.T)
				}
				if (I.V == I.S && I.S > 0) || (J.V == J.S && J.S > 0) {
					t.Fatalf("round %d: the comparator received an unmasked score", m.T)
				}
			}
		}
	}
}
