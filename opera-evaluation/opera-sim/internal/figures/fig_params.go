package figures

// Fig. 3 (RQ2): sensitivity of the V2-32 auction time (k = 4) to the number
// of attributes d (a), the masking width w (b) and the modulus size |N| for
// V1-32, V2-32 and V3-32 (c). The reference point (d = 6, w = 32, 3072 bits)
// is C2.1-*-k4 from the scaling runs.
var _ = register(Figure{
	Seq: 30, Name: "params", Paper: "Fig. 3", RQ: "RQ2",
	Title:   "Auction time against attributes d, width w and modulus size",
	Outputs: []string{"fig_eval_params.pdf"},
	Plot:    "params",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions (d, w and |N| come from the matrix row)",
		"workload:   internal/workload/workload.go (policies and offers for d attributes)",
		"plot:       analysis/paper_figs.py fig_params",
	},
	Steps: []Step{
		measured("a1", "C2.1-V1-32-k4", "C2.1-V2-32-k4", "C2.1-V3-32-k4",
			"C2.2-V2-32-d1", "C2.2-V2-32-d3", "C2.2-V2-32-d12", "C2.2-V2-32-d20"),
		measured("a2a", cat(
			expand("C2.3-V2-", "14", "16", "24", "48", "64"),
			expand("C2.4-", "V1-32-b1024", "V1-32-b2048", "V2-32-b1024", "V2-32-b2048",
				"V3-32-b1024", "V3-32-b2048"))...),
	},
})
