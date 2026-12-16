package figures

// Fig. 4 (RQ3): CPU time of each named computation step of an auction with
// k = 10, per version, so that the offer verification, the round proofs
// and the comparator work can be compared. It reads the per-step spans of
// the k = 10 scaling runs.
var _ = register(Figure{
	Seq: 50, Name: "steps", Paper: "Fig. 4", RQ: "RQ3",
	Title:   "CPU time per computation step (k = 10)",
	Outputs: []string{"fig_eval_steps.pdf", "tab_eval_steps.tex"},
	Plot:    "steps",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions (span records per step)",
		"steps:      internal/simnet/sim.go Activity.Compute (named steps, measured thread CPU)",
		"plot:       analysis/paper_figs.py fig_steps (span_stats)",
	},
	Steps: []Step{
		measured("a1", "C2.1-V1-32-k10", "C2.1-V2-32-k10", "C2.1-V3-32-k10"),
	},
})
