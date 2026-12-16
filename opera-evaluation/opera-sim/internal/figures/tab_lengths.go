package figures

// Table 11 (RQ7 (e)): size of every message type over V2-32 auctions with
// random inputs (k = 4, 3072 bits): count, mean, range and standard
// deviation, and the correlation of each varying size with the sender's
// score.
var _ = register(Figure{
	Seq: 130, Name: "lengths", Paper: "Table 11", RQ: "RQ7",
	Title:   "Message sizes: is there a length channel?",
	Outputs: []string{"tab_eval_lengths.tex"},
	Plot:    "lengths",
	Code: []string{
		"experiment: internal/experiment/leak.go Env.runLengths",
		"encoding:   internal/protocol/wire.go, internal/codec/codec.go (message framing)",
		"plot:       analysis/paper_figs.py tab_lengths",
	},
	Steps: []Step{measured("a2b", "C9.2-lengths")},
})
