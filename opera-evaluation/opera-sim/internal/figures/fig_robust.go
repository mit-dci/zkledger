package figures

// Fig. 10 (RQ6): (a) false rejections of honest auctions against the
// participant timeout T under 1% loss, 10% jitter, 2 s clock skew and a
// party restart (V2-32, k = 4, 50 ms); the runs record the longest wait,
// from which the rejection rate at every T follows. (b) Time to a
// certificate when 0, 12.5% or 25% of the sellers abort in their first
// round and the buyer reruns without them (k = 8, fixed step durations,
// T = 30 s).
var _ = register(Figure{
	Seq: 110, Name: "robust", Paper: "Fig. 10", RQ: "RQ6",
	Title:   "False rejections against the timeout; aborts and reruns",
	Outputs: []string{"fig_eval_robust.pdf"},
	Plot:    "robust",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions, Env.frrSummary (C8.2 profiles: matrix.go applyProfile)",
		"experiment: internal/experiment/concurrent.go Env.runAbortReruns (C8.4)",
		"timeouts:   internal/protocol/run.go Config.ReceiptTimeout, Config.RelayTimeout, Config.Bound",
		"plot:       analysis/paper_figs.py fig_robust",
	},
	Steps: []Step{
		measured("b1t", "C8.2-loss1", "C8.2-jitter10"),
		measured("b1t3", "C8.2-skew2s", "C8.2-restart"),
		with(fixed("b1a", "C8.4-f0", "C8.4-f12.5"), "fixed step durations, T = 30 s", "--timeout", "30s"),
		with(fixed("b1a2", "C8.4-f25"), "fixed step durations, T = 30 s", "--timeout", "30s"),
	},
})
