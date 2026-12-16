# opera-sim: an evaluation simulator for OPERA

`opera-sim` runs the experiments of the evaluation section (`../evaluation.tex`,
`../EVALUATION_PLAN.md`, `../experiment_matrix.csv`). It executes the protocol
with **real cryptography** in a **virtual-time network and CPU model**:

- **BGN** over a composite-order type-A1 pairing (PBC through `github.com/Nik-U/pbc`,
  vendored and patched in `third_party/pbc`).
- **Pedersen** commitments and the χ range proof over ristretto255.
- **Ed25519** for signatures, receipts and certificates.
- Every proof (π_key, π_off, π_tok, π_xk, π_in, χ) is generated and verified. Every message
  is encoded, sent, decoded and membership-checked.

The measured CPU time of each computation is charged to the party's virtual clock, on a
finite number of cores. Messages arrive after a modelled delay: one-way latency, jitter,
loss with retransmission, bandwidth and FIFO links.

It writes logs in the operabench schema (`../harness/operabench`), so
`../analysis/aggregate.py` reads them unchanged.

## Build

Prerequisites: Go ≥ 1.23, GMP, and PBC built from source (it is not packaged on most
distributions):

```bash
sudo apt-get install -y libgmp-dev flex bison libtool autoconf automake autoconf-archive
```

```bash
git clone https://github.com/blynn/pbc && cd pbc && mkdir -p m4 && autoreconf -fi
```

```bash
./configure --prefix=/usr/local && make -j && sudo make install && sudo ldconfig
```

Then, in this directory:

```bash
go build -o opera-sim ./cmd/opera-sim
```

```bash
go test ./internal/...
```

Set `OPERA_TEST_KEYS=<dir>` to cache the test keys between test runs. `go test -short`
skips the GC stress test.

## Commands

| Command | What it runs |
|---|---|
| `opera-sim list` | How every matrix row maps to a procedure, and why skipped rows are skipped |
| `opera-sim matrix --exp E2.1,E4 --out results` | Rows of the matrix (`--exp` takes prefixes, `--config` ids, `--priority` P1–P3) |
| `opera-sim run --version V3-32 --k 20 --rtt-ms 50 --auctions 30` | One configuration; every matrix column is a flag |
| `opera-sim micro --bits 3072 --auctions 200` | E3.1 micro-benchmarks (primitives, every proof, receipts, certificate chain) |
| `opera-sim attack --version V2-16 --k 4` | Every applicable violation class A01–A30 (E8.1) |
| `opera-sim chain --topology waxman100 --L 6 --k 10` | E10.1 chain-level simulation |
| `opera-sim figure network` | The experiments behind one figure or table of the paper, then the plot (see below) |

These flags are shared by all commands:

| Flag | Meaning |
|---|---|
| `--bits` | Override the modulus size (e.g. 512 for a quick check) |
| `--scale`, `--max-auctions`, `--max-restarts` | Shrink the repetitions |
| `--key-cache DIR` | Reuse seller keys across restarts and runs. Key generation at 3072 bits dominates setup. |
| `--const-bsgs` | Constant-time extraction |
| `--member full\|curve\|none` | Decode membership check |
| `--timeout` | Participant timeout |
| `--seed` | Base seed |
| `--arm-slowdown X` | Measured arm64/x86 CPU-time ratio. Required for the arm64 rows. |
| `--region-rtt FILE` | Measured region RTT matrix, JSON in ms (T3 rows) |
| `--cost-model FILE`, `--topology-dir DIR`, `--calibrate N` | E10.1 inputs, see below |

### A quick check of the whole pipeline

```bash
./opera-sim matrix --priority P1 --bits 512 --scale 0.02 --max-restarts 1 --key-cache /tmp/keys --out quick --keep-going
```

```bash
python3 -I ../analysis/aggregate.py summary quick/logs/*.csv
```

Numbers at 512 bits are only for checking the pipeline. Report 3072-bit runs.

## One figure at a time: `opera-sim figure`

`internal/figures` has one Go file per figure or table of the evaluation section
(`fig_scaling.go`, `fig_network.go`, `fig_attacks.go`, ...). Each file names the
configurations of the campaign that feed the plot, the matrix and flags that produced
them, the experiment code that computes the values, and the function of
`analysis/paper_figs.py` that draws it. Run from `opera-evaluation/`:

```bash
opera-sim/opera-sim figure list
```

```bash
opera-sim/opera-sim figure network --dry-run
```

```bash
opera-sim/opera-sim figure network --key-cache /tmp/keys3072
```

```bash
opera-sim/opera-sim figure network --plot-only
```

`--dry-run` prints the commands, `--plot-only` redraws from the existing results in
`campaign/out`, and a full run repeats the published configurations (3072-bit keys:
minutes to hours per figure) into `campaign/out/fig-<name>-<matrix>`, which the plotting
code prefers over the original phase. Figures go to `figures-out/`. A quick check with
`--bits 512 --max-auctions 2` writes its results to `figures-out/quick-results` instead,
so it never replaces the campaign's results.

Names: `correct` (RQ1 text), `scaling` (Fig. 2, Table 3), `params` (Fig. 3), `micro`
(Tables 4 and 7), `steps` (Fig. 4), `ablation` (Fig. 5), `party` (Fig. 6, Table 5),
`network` (Fig. 7), `concurrency` (Fig. 8, Table 6), `attacks` (Table 8, Fig. 9),
`robust` (Fig. 10), `analytic` (Figs. 11-14, Tables 9-10, computed from the
specification), `lengths` (Table 11), `timing` (Fig. 15), `chain` (Figs. 16-17,
Table 12).

## Outputs

- `<out>/logs/<config_id>.csv`: one row per span, value, micro-benchmark and traffic counter
  (operabench schema). Spans carry virtual times; the CPU columns are measured.
- `<out>/summary.csv`: `config_id, exp, kind, metric, value, ci_lo, ci_hi, n, note`.
  - Times: medians with a bootstrap 95% CI, plus p95.
  - Rates: Wilson intervals.
  - Chain metrics: means over seeds with a bootstrap CI.

## How matrix rows map to procedures

| Rows | Procedure | Main metrics |
|---|---|---|
| E1.1, E1.2, E1.5, E2.x, E3.2, E3.3, E4.x, E5.x, E6.2, E6.4, E7.1 | honest auctions | `completed`, `winner_match` (against the plaintext winner on the admitted set), `T_auc`, `T_offer`, `T_rounds`, `T_verify`, `T_cert`, `T_setup`, `cert_bytes`; per-phase spans and per-message bytes in the logs |
| E1.3 | metamorphic relations M1–M5 | `relation_holds.Mx` |
| E1.4 | edge cases | `k=0`, `k=1`, `k=2`, `S=0`, `S=B_r`, `x=M`, all-equal, `w=w_min`; refusal of `w_min−1` |
| E3.1 | micro-benchmarks | median ms with CI and size of every primitive and proof |
| E6.1 | `c` concurrent auctions on one auctioneer and one comparator machine | throughput, p95 latency, auctioneer and comparator utilisation |
| E6.3 | one seller set shared by concurrent auctions | per-round time, latency |
| E7.2, E7.3 | key generation and proofs per size; setup amortisation | |
| E8.1 | violation injection A01–A30 | `detection_rate`, `attribution_accuracy`, `TTR`, wasted honest CPU, rejection cost per invalid offer (A29), `A30.accepted` |
| E8.2 | benign fault profiles (loss, jitter, clock skew, restarts) | false-rejection rate as a function of the timeout |
| E8.4 | `f`% of sellers abort; rerun without the blamed seller | completion after reruns, completion time, reruns |
| E9.2 | lengths of every message type | distinct sizes, std, correlation with the sender's score |
| E9.3 | timing, end to end and for the round step alone; early-exit and constant-time BSGS | KSG mutual information (bits) with permutation p-value, Pearson, cost of constant time |
| E9.4 | two input distributions with the same ideal leakage | cross-validated AUC of a boosted-stump classifier on public features, and on public features plus timing |
| E10.1 | chain-level simulation | see below |

### E10.1: the chain-level simulator (`internal/chainsim`)

**Topologies**
- Waxman graphs on a 4000 × 2500 km plane.
- Topology Zoo GML files, with great-circle distances.
- Links have 0.005 ms/km of propagation latency.

**Requests and capacity**
- Requests arrive as a Poisson process at 0.25–2× saturation and hold resources for an
  exponentially distributed time.
- Each chain has `L` functions drawn from an 8-function catalogue; each function has CPU,
  memory and bandwidth demands.
- Domains have finite capacity. A domain bids only when it can serve the function. Capacity
  can be taken by another request while a decision is in progress, so reservations can fail.

**QoS noise and SLA**
- Reported QoS is noisy (±5%), and 5% of domains overstate it by 20%.
- SLA monitoring compares the measured latency with the opened commitment.

**Strategies** (rerun budget `R`)
- **M0**: independent parallel auctions. If the chain misses its latency bound, the winner
  with the largest detour is excluded and its function is auctioned again.
- **M1**: as M0, but candidates are first filtered on public location: each function gets an
  equal share of the latency slack.
- **M2**: auctions in chain order. Each is conditioned on the previous winners, the seller's
  own committed latency, and the cheapest public completion of the rest of the chain.

**Baselines**
- **OPT**: an exact label-setting dynamic program, equivalent to the ILP for the latency bound.
- **GREEDY**: the M2 rule in plaintext.
- **TTP**: the M2 rule with a trusted comparator.
- **RAND**: a random feasible placement.

**Decision times**
- They come from a cost model `T(k, rtt) = α + β·k + rtt·(γ + E·(k−1))`.
- By default it is fitted to simulated auctions of the row's version at `k ∈ {2, 4, 8}` and
  RTT ∈ {0.3, 50} ms. The fit is cached as `<out>/cost_model_*.json`.
- Alternatively, pass `--cost-model` with these fields, or with the phase coefficients
  (`a0 … c1`, `d`, `w`) fitted by `aggregate.py model`.

**Metrics**
- Acceptance ratio, feasibility, reruns, decision time p50/p95, SLA satisfaction, CPU
  utilisation and reservation failures.
- Bits disclosed per accepted request (comparison outcomes revealed to the auctioneer).
- Price of privacy against OPT, split into its per-function-allocation part
  (OPT − GREEDY) and its decision-time part (GREEDY − OPERA).
- Overstater detection rate, deployments to detection, and false-flag rate.

The load sweep runs at `R = 1`. The `R ∈ {0, 1, 2, 3}` sweep runs at 70% load.

## What the simulator does not do

These limitations are stated so that no number is over-read:

- **V2-P (prime-order backend)** is not implemented; those rows are skipped.
- **External baselines** (PPAS-TTP, MP-SPDZ, ABY, Lattigo; E11.1) are out of scope. The TTP
  strategy in E10.1 uses a nominal cost (5 ms + 0.5 ms per seller), not a measurement.
- **Energy** (E6.5, RAPL) cannot be measured; the E2.1 rows give the CPU time.
- **arm64 sellers** are modelled by scaling the measured x86 CPU time by `--arm-slowdown`,
  which must itself be measured on the device (`opera-sim micro` there). Without it, those
  rows are skipped.
- **The WAN (T3)** uses a nominal five-region RTT matrix unless `--region-rtt` supplies a
  measured one.
- **Virtual time**:
  - Network effects are modelled, not emulated.
  - CPU time is measured on this host and placed on the party's cores. Concurrent work is
    placed in the first free slot, without preemption; this is not processor sharing.
  - Core counts above the host's are modelled, not real.
  - Times are reproducible in distribution, not bit for bit.
- **The false-rejection rate (E8.2)** is derived after the fact from the longest
  timeout-governed wait of each honest auction run with a long timeout.
- **Topology Zoo files** are not bundled: download them yourself and point `--topology-dir`
  at `zoo-A.gml` and `zoo-B.gml`. Without them, those rows are skipped.
- **Fuzzing (E8.3)** runs one target at a time, outside the matrix:

  ```bash
  go test -run='^$' -fuzz=FuzzOpen -fuzztime=10m ./internal/protocol/
  ```

  The other targets are `FuzzDecodeReceipt`, `FuzzDecodeAdmission`, `FuzzDecodeCertificate`
  and `FuzzDecodePolicy`.

## Correctness of the simulator itself

**Scheduler**
- `internal/simnet` is a conservative parallel discrete-event scheduler. A blocked receive is
  resolved only when no message with an earlier virtual arrival can still be produced. The
  bound comes from the lower bounds of all possible senders, plus the link lookahead.
- The initial activities of a run are registered before any of them runs (`Sim.Go`).
  Otherwise, under CPU load, an early receive could see no possible sender and time out
  too early.
- `TestCausality`, `TestStartGate` and `TestCoreContention` cover this.

**Protocol tests** (`internal/protocol`)
- `TestHonestAuctions`: every version × LIN/BKT × k.
- `TestTies`: the lower index wins.
- `TestNoSellers`: the empty auction.
- `TestViolations`: every violation class on V1, V2 and V3, checking detection and attribution.

**PBC patches** (`third_party/pbc/PATCHED.md`)
- The upstream wrapper frees C memory in finalizers while C calls still use it.
- Without the patch, `TestUnderGC` crashes within a second, and honest elements sporadically
  fail the membership check under load. Both effects would silently bias measurements.

**Fuzzing**
- The fuzz targets require canonical encodings. They found a non-canonical presence flag in
  receipts, which is now fixed.
