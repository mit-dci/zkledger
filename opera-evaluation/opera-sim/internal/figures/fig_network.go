package figures

// Fig. 7 (RQ4): network delay and tournament shape. (a)/(b) Auction time
// and round time against the RTT (0.3 to 200 ms) for the linear (LIN) and
// bracket (BKT) tournaments, k = 8. (c) Jitter and segment loss at 50 ms,
// k = 4. All runs use the fixed-duration mode, so only the network varies.
var _ = register(Figure{
	Seq: 80, Name: "network", Paper: "Fig. 7", RQ: "RQ4",
	Title:   "Auction time against RTT, tournament shape, jitter and loss",
	Outputs: []string{"fig_eval_network.pdf"},
	Plot:    "network",
	Code: []string{
		"experiment: internal/experiment/run.go Env.runAuctions (rtt, jitter, loss from the matrix row)",
		"network:    internal/simnet/sim.go Sim.arrival (serialization, delay, jitter, loss with retransmission)",
		"fixed mode: internal/simnet/sim.go Activity.Compute (Sim.Fixed durations), internal/experiment/matrix.go costTable",
		"plot:       analysis/paper_figs.py fig_network",
	},
	Steps: []Step{
		fixed("a2n", cat(
			expand("C5.1-LIN-k8-rtt", "0.3", "25", "50", "100", "200"),
			expand("C5.1-BKT-k8-rtt", "0.3", "25", "50", "100", "200"),
			expand("C5.2-", "j0-l0", "j10-l0", "j0-l0.1", "j0-l1", "j10-l1"))...),
	},
})
