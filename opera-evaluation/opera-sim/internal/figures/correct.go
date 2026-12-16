package figures

// RQ1, correctness (no figure; the numbers of Section 7.2: winner
// agreement, metamorphic relations, boundary inputs).
//
// Every certified winner is compared with the plaintext (V0) winner on the
// same admitted set and order. The 1024-bit runs with full proofs (C1.1-*-b1024),
// the Ideal variants (C1.1-*-Ideal-*), the bracket tournaments (C1.1-V2-32-BKT-*,
// C1.5-*) and the metamorphic pairs (C1.3-M1..M5) run on the matrices that
// produced the published counts, including the reduced resume matrices.
var _ = register(Figure{
	Seq: 10, Name: "correct", Paper: "Section 7.2 (text)", RQ: "RQ1",
	Title:   "Winner agreement with the plaintext winner, metamorphic relations and boundary inputs",
	Outputs: []string{"measured_values.tex (CorrRuns, CorrOk, RelOk, EdgeOk, ...)"},
	Plot:    "correct",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions -> internal/protocol/run.go RunAuction (Result.Correct)",
		"experiment: internal/experiment/correct.go Env.runMetamorphic (M1-M5), Env.runEdge (boundary inputs)",
		"plot:       analysis/paper_figs.py tab_correct",
	},
	Steps: []Step{
		measured("b1l", "C1.4-V1-32", "C1.4-V2-32", "C1.4-V3-32",
			"C1.1-V1-32-k2-b1024", "C1.1-V1-32-k4-b1024", "C1.1-V1-32-k10-b1024",
			"C1.1-V2-32-k2-b1024", "C1.1-V2-32-k4-b1024", "C1.1-V2-32-k10-b1024"),
		measured("b1l2", "C1.1-V3-32-k2-b1024", "C1.1-V3-32-k4-b1024"),
		measured("b1l4", "C1.1-V3-32-k10-b1024"),
		measured("b1l3", "C1.1-V2-32-BKT-k10-b1024"),
		measured("b2", "C1.1-V1-Ideal-k2"),
		measured("b2r1", "C1.1-V1-Ideal-k4", "C1.1-V1-Ideal-k10", "C1.1-V1-Ideal-k20"),
		measured("b2r2", "C1.1-V2-Ideal-k2", "C1.1-V2-Ideal-k4", "C1.1-V2-Ideal-k10"),
		measured("b2r3", "C1.1-V2-Ideal-k20", "C1.5-V2-Ideal-BKT-k20"),
		measured("b2r4", "C1.3-M1"),
		measured("b2r5", "C1.3-M2", "C1.3-M3", "C1.3-M4", "C1.3-M5"),
	},
})
