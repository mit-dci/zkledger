package figures

// Fig. 5 (RQ3): cost of the round protections. (a) Round time of V1-32,
// V3-32, V2-32 and V2 without pi_tok, pi_xk or pi_in (k = 4). (b) Offer
// verification with the full order-N membership check against the curve
// check only (C3.3-*-curve, run with --member curve).
var _ = register(Figure{
	Seq: 60, Name: "ablation", Paper: "Fig. 5", RQ: "RQ3",
	Title:   "Round-protection ablation and membership-check cost",
	Outputs: []string{"fig_eval_ablation.pdf"},
	Plot:    "ablation",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions; ablated versions in internal/protocol/config.go ParseVersion",
		"membership: internal/bgn/bgn.go PublicKey.DecodeG1/DecodeGT with --member full|curve",
		"plot:       analysis/paper_figs.py fig_ablation (round_samples, boot_median_ci)",
	},
	Steps: []Step{
		measured("a1", "C2.1-V1-32-k4", "C2.1-V2-32-k4", "C2.1-V3-32-k4"),
		measured("a2a", "C3.2-V2-tok", "C3.2-V2-xk", "C3.2-V2-in"),
		with(measured("a2m", "C3.3-V1-32-curve", "C3.3-V2-32-curve", "C3.3-V3-32-curve"),
			"decode with the curve check only", "--member", "curve"),
	},
})
