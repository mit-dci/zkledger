# OPERA: redesigned Section 7 (Evaluation)

A deeper replacement for the evaluation section of *OPERA: Privacy-Preserving
Multi-Attribute Auction Architecture for Cross-Domain SFC Resource Allocation*.
It extends the draft's six RQs to eleven, which cover correctness, latency, cost
breakdown, communication, WAN, throughput, verifiability, robustness, leakage,
chain-level outcomes and same-testbed baselines.

| File | What it is |
|---|---|
| `evaluation.tex` | Drop-in `\section{Evaluation}`: text, 19 tables and 13 figures, placeholders |
| `preview.pdf` | The section compiled on its own (13 pages, two-column) |
| `preview.tex` | Wrapper used to build the preview |
| `EVALUATION_PLAN.md` | Why each experiment exists, how to run and instrument it, budget, findings so far |
| `experiment_matrix.csv` | 351 configurations: factors, repetitions, priority, planning estimate of cost |
| `analysis/opera_analytic.py` | Computes everything that follows from the specification (leakage, bounds, fidelity) → `generated/`, `figures/` |
| `analysis/aggregate.py` | Statistics for measured logs: summaries, bootstrap CIs, comparisons, cost-model fit |
| `analysis/make_matrix.py` | Regenerates `experiment_matrix.csv` |
| `harness/operabench/` | Go instrumentation (spans, CPU, RSS, per-message bytes → CSV), with tests |
| `harness/netem.sh` | `tc netem`/`tbf` profiles for the WAN experiments |
| `opera-sim/` | Go simulator that runs the matrix: real BGN (PBC), ristretto255 and Ed25519 crypto in a virtual-time network/CPU model; writes operabench logs. See `opera-sim/README.md` |

## Value conventions in the LaTeX

- **Red `[…]` / `\tbd{}`**: must be measured on the prototype. `[?]` marks an empty slot.
- **Blue / `\draft{}`**: a number from the current draft. Keep it only if the re-run reproduces it.
- **Black numbers** in RQ1's fidelity study and RQ9 (a)–(d): computed from the specification by
  `opera_analytic.py`. They are exact or Monte Carlo values, independent of the prototype, and
  pulled in through macros in `generated/analytic_values.tex`.

No measured value was invented. Placeholder figures are drawn as labelled boxes that
state their axes and series.

## Use in the paper

```latex
\newcommand{\evalroot}{opera-evaluation/}
\input{opera-evaluation/evaluation}
```

The section needs `booktabs`, `multirow`, `tabularx`, `xcolor`, `graphicx` and
`amsmath`. Cross-references to other parts of the paper (Section 5.3, Eq. (38),
Table 1, Fig. 10, PPAS [9]) are written literally: swap them for your `\ref` and
`\cite` keys.

## Rebuild

```bash
python3 -I analysis/opera_analytic.py
```

```bash
pdflatex preview.tex && pdflatex preview.tex
```

The first command needs numpy, scipy and matplotlib, and takes about 30 s with a fixed seed.

## What was checked here

- `opera_analytic.py` reproduces the draft's own numbers (`H_out(20)` = 9.7 bits, 2.6
  incumbent changes, log2(20!) = 61.1, `B_aff` = 16,064, 14-bit minimum width, 10
  binary-search meetings). Its closed forms match exhaustive enumeration for `k ≤ 8`.
- `harness/operabench`: `go vet` and `go test` pass (Go 1.24; written for Go ≥ 1.21).
- `aggregate.py` recovered known coefficients from synthetic logs (0.1% hold-out error).
- `netem.sh` is syntax-checked only. This container's kernel has no netem module, so
  run it once on T2 and confirm with `ping` before the RQ5 campaign.

## Running the experiments in the simulator

`opera-sim` maps every row of `experiment_matrix.csv` to a procedure. It runs 304 of the
351 rows and states, for each of the other 47, why it does not run it (analytic rows,
external baselines, V2-P, energy, arm64 without a measured slowdown factor).

```bash
cd opera-sim && go build -o opera-sim ./cmd/opera-sim && ./opera-sim list
```

```bash
./opera-sim matrix --priority P1 --key-cache keys --out results
```

```bash
python3 -I ../analysis/aggregate.py summary results/logs/*.csv --span auction.total
```

Build prerequisites, the mapping of rows to procedures, outputs and limitations are in
`opera-sim/README.md`.
