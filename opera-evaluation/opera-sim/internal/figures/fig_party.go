package figures

// Fig. 6 and Table 5 (RQ3): work and traffic per party (buyer, auctioneer,
// comparator, sellers): CPU time, bytes sent and received, and messages,
// against k and per version. It reads the per-party records of the
// scaling runs.
var _ = register(Figure{
	Seq: 70, Name: "party", Paper: "Fig. 6, Table 5", RQ: "RQ3",
	Title:   "CPU time and traffic per party",
	Outputs: []string{"fig_eval_party.pdf", "tab_eval_party.tex"},
	Plot:    "party",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions; per-party log rows from internal/metrics/metrics.go",
		"traffic:    internal/simnet/sim.go (bytes and messages per link)",
		"plot:       analysis/paper_figs.py fig_party (party_costs)",
	},
	Steps: []Step{
		measured("a1", cat(
			expand("C2.1-V2-32-k", "2", "4", "6", "10", "20"),
			expand("C2.1-V1-32-k", "4", "20"),
			expand("C2.1-V3-32-k", "4", "20"))...),
	},
})
