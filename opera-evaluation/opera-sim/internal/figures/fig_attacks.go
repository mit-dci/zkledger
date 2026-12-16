package figures

// Table 8 and Fig. 9 (RQ6): the scripted violations A01-A29 and the benign
// control A30, injected by one corrupted party into auctions with k = 4:
// detections per version, the check that fired, and the median time from
// injection to detection (V2-32, 3072 bits). V1-32 and V3-32 use 1024-bit
// keys, because no check depends on the modulus size.
//
// A24 (selective abort) fires only when the attacker's score is below
// B_r/2, so it runs in eight auctions; A30 holds every round message for
// 0.9 T and runs with T = 60 s.
var _ = register(Figure{
	Seq: 100, Name: "attacks", Paper: "Table 8, Fig. 9", RQ: "RQ6",
	Title:   "Attack detection, attribution and time to detection",
	Outputs: []string{"tab_eval_attacks.tex", "fig_eval_ttr.pdf"},
	Plot:    "attacks",
	Code: []string{
		"command:    cmd/opera-sim/main.go cmdAttack (one config E8.1-<version>-<class>-k4 per class)",
		"faults:     internal/protocol/run.go AllFaults, FaultApplies, newFault, Result.Detection",
		"injection:  internal/protocol/seller.go (flood, fuzzSend, sendDelayed, badSequence), auctioneer.go, comparator.go",
		"experiment: internal/experiment/run.go Env.faultSummary (detection_rate, attribution, TTR)",
		"plot:       analysis/paper_figs.py tab_attacks, fig_ttr",
	},
	Steps: []Step{
		{Cmd: "attack", Args: []string{"--version", "V2-32", "--k", "4", "--auctions", "2", "--timeout", "30s"},
			Note: "every class that applies to V2-32"},
		{Cmd: "attack", Args: []string{"--version", "V2-32", "--k", "4", "--auctions", "8", "--timeout", "30s", "--only", "A24"},
			Note: "A24 is injected only when the attacker's score is below B_r/2"},
		{Cmd: "attack", Args: []string{"--version", "V2-32", "--k", "4", "--auctions", "4", "--timeout", "60s", "--only", "A30"},
			Note: "benign 0.9 T hold; T = 30 s leaves too little margin for the round computation"},
		{Cmd: "attack", Args: []string{"--version", "V1-32", "--k", "4", "--auctions", "2", "--modulus-bits", "1024", "--timeout", "30s"}},
		{Cmd: "attack", Args: []string{"--version", "V3-32", "--k", "4", "--auctions", "2", "--modulus-bits", "1024", "--timeout", "30s"}},
	},
})
