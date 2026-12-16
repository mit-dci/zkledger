package figures

// Figs. 11-14 and Tables 9-10 (RQ7 (a)-(d)): the leakage permitted by the
// security model, computed from the specification (not simulated):
// outcome bits of one auction per tournament (Fig. 11, Table 9), their
// accumulation over repeated auctions (Fig. 12), a binary-search attack
// on the comparison oracle (Fig. 13) and affine relations between masked
// values (Fig. 14, Table 10).
var _ = register(Figure{
	Seq: 120, Name: "analytic", Paper: "Figs. 11-14, Tables 9-10", RQ: "RQ7",
	Title:    "Permitted leakage: single and repeated auctions, binary search, affine relations",
	Outputs:  []string{"fig_leak_single.pdf", "fig_leak_repeated.pdf", "fig_binsearch.pdf", "fig_affine.pdf", "tab_tournament_leakage.tex", "tab_affine.tex"},
	Plot:     "analytic",
	Analytic: true,
	Code: []string{
		"analysis:   analysis/opera_analytic.py (writes generated/analytic_results.json and the two tables)",
		"plot:       analysis/paper_figs.py fig_analytic",
	},
})
