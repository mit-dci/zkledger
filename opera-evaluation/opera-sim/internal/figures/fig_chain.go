package figures

// Figs. 16-17 and Table 12 (RQ8): SFC chains of L = 2, 4, 6, 8 functions
// on Waxman graphs with 50, 100 and 200 domains. Fig. 16: acceptance ratio
// against the offered load per strategy (M0, M1, M2, OPT, GREEDY, TTP,
// RAND). Fig. 17: decision time, rerun budget and utility lost relative to
// OPT. Table 12: all sizes at load 0.7.
//
// The chain simulator does not run cryptography; the OPERA decision time
// comes from the cost model T = alpha + beta k + RTT (gamma + E (k - 1)),
// fitted to simulated 3072-bit V2-32 auctions (fixed-duration mode) when
// the first configuration runs (C10.1-wax50-L2-calibration).
var _ = register(Figure{
	Seq: 150, Name: "chain", Paper: "Figs. 16-17, Table 12", RQ: "RQ8",
	Title:   "Chain-level acceptance, decision time and price of privacy",
	Outputs: []string{"fig_eval_chain.pdf", "fig_eval_chain_cost.pdf", "tab_eval_chain.tex"},
	Plot:    "chain",
	Code: []string{
		"experiment: internal/experiment/chain.go Env.runChain, Env.costModel, Env.calibrate",
		"simulator:  internal/chainsim/sim.go Run, Scenario, Summarise; strategies in state.plan",
		"topology:   internal/chainsim/topology.go Waxman",
		"plot:       analysis/paper_figs.py fig_chain, chain_text",
	},
	Steps: []Step{
		with(fixed("c", cat(
			expand("C10.1-wax50-L", "2", "4", "6", "8"),
			expand("C10.1-wax100-L", "2", "4", "6", "8"),
			expand("C10.1-wax200-L", "2", "4", "6", "8"))...),
			"the first configuration calibrates the cost model with fixed step durations"),
	},
})
