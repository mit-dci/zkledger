package figures

// Fig. 15 (RQ7 (e)): timing audit. Extraction time of the masked value v
// with early-exit and constant-time BSGS against v in isolated round steps
// (C9.3-micro), the information the commitment arrival offset carries in
// complete auctions (C9.3-e2e), and the distinguisher over public features
// and timing (C9.4: stratified 5-fold cross-validated AUC of boosted
// stumps with a permutation p-value).
var _ = register(Figure{
	Seq: 140, Name: "timing", Paper: "Fig. 15", RQ: "RQ7",
	Title:   "Timing leakage of the extraction and the distinguisher",
	Outputs: []string{"fig_eval_timing.pdf"},
	Plot:    "timing",
	Code: []string{
		"experiment: internal/experiment/leak.go Env.runTimingMicro (C9.3-micro), Env.runTiming (C9.3-e2e), Env.runDistinguisher (C9.4)",
		"extraction: internal/bgn/bsgs.go (early exit and constant time)",
		"statistics: internal/stats/stats.go KSG, PermutationP (mutual information); CrossValAUC, PermutationAUCp (distinguisher)",
		"plot:       analysis/paper_figs.py fig_timing",
	},
	Steps: []Step{
		measured("a2b", "C9.3-micro", "C9.3-e2e"),
		with(measured("b2t", "C9.4-b1024"), "run alone: the features include timing", "--timeout", "30s"),
	},
})
