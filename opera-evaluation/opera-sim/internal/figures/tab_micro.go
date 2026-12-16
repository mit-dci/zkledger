package figures

// Table 4 and Table 7 (RQ3, RQ5): cost of every primitive and proof at
// 3072 bits (generate and verify, sizes), and the key setup per seller
// (BGN key generation and key-validity proof) at 1024, 2048 and 3072 bits.
var _ = register(Figure{
	Seq: 40, Name: "micro", Paper: "Table 4, Table 7", RQ: "RQ3",
	Title:   "Primitive and proof costs; key setup per seller",
	Outputs: []string{"tab_eval_micro.tex", "measured_values.tex (key setup, Table 7)"},
	Plot:    "micro",
	Code: []string{
		"experiment: internal/experiment/micro.go Env.runMicro (E3.1), Env.runKeys (E7.2)",
		"proofs:     internal/zk/*.go (offer, token, xk, in, keyproof, chi); internal/bgn/bgn.go",
		"plot:       analysis/paper_figs.py tab_micro",
	},
	Steps: []Step{
		measured("a1", "C3.1-3072", "C7.2-1024", "C7.2-2048", "C7.2-3072"),
	},
})
