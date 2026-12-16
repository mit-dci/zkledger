package figures

// Fig. 2 and Table 3 (RQ2): auction time T_auc against the number of
// sellers k for V0 (plaintext), V1-32, V2-32 (full OPERA) and V3-32, with
// 3072-bit keys on a LAN; panel (b) splits the k = 20 auction into its
// phases (offer, admission, rounds, certificate). Table 3 lists T_auc with
// its confidence interval and the fitted slope per seller.
//
// The same runs also feed Fig. 4 (steps), Fig. 6 and Table 5 (party).
var _ = register(Figure{
	Seq: 20, Name: "scaling", Paper: "Fig. 2, Table 3", RQ: "RQ2",
	Title:   "Auction time against the number of sellers, per version, and its phases",
	Outputs: []string{"fig_eval_scaling.pdf", "tab_eval_scaling.tex"},
	Plot:    "scaling",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions, Env.summarise (T_auc, phase spans)",
		"protocol:   internal/protocol/run.go RunAuction; auctioneer.go, seller.go, comparator.go, buyer.go",
		"plot:       analysis/paper_figs.py fig_scaling",
	},
	Steps: []Step{
		measured("a1", cat(
			expand("C2.1-V0-k", "2", "4", "10", "20", "50", "100"),
			expand("C2.1-V1-32-k", "2", "4", "6", "10", "20"),
			expand("C2.1-V2-32-k", "2", "4", "6", "10", "20"),
			expand("C2.1-V3-32-k", "2", "4", "6", "10", "20"))...),
		measured("a2b", "C2.1-V0-k6"),
	},
})
