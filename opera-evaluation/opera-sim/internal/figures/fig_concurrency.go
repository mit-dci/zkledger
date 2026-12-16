package figures

// Fig. 8 and Table 6 (RQ5): batches of c = 1, 2, 4, 8 concurrent V2-32
// auctions (k = 4, 3072 bits) sharing one auctioneer and one comparator
// with two cores each: throughput, median and 95th-percentile latency,
// and CPU utilization of the auctioneer and of both servers. C6.3-m*
// shares sellers between concurrent auctions.
var _ = register(Figure{
	Seq: 90, Name: "concurrency", Paper: "Fig. 8, Table 6", RQ: "RQ5",
	Title:   "Throughput and latency of concurrent auctions",
	Outputs: []string{"fig_eval_concurrency.pdf", "tab_eval_concurrency.tex"},
	Plot:    "concurrency",
	Code: []string{
		"experiment: internal/experiment/concurrent.go Env.runConcurrent (E6.1, E6.3)",
		"cores:      internal/simnet/sim.go Machine.place (shared cores of a server)",
		"plot:       analysis/paper_figs.py fig_concurrency (auctioneer_util)",
	},
	Steps: []Step{
		measured("a2b", "C6.1-c1", "C6.1-c2", "C6.1-c4", "C6.1-c8", "C6.3-m1", "C6.3-m2", "C6.3-m4"),
	},
})
