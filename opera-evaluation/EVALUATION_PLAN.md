# OPERA: redesigned evaluation, experiment plan

This is the companion to `evaluation.tex`, the drop-in replacement for Section 7.
The LaTeX file holds the text that goes into the paper. This file holds what the
paper does not print: why each experiment exists, how to run it, how to measure
it, what it costs, and what the analysis already shows.

---

## 1. What changes relative to the current Section 7

| Gap in the current draft | Where it is addressed |
|---|---|
| Auction time excludes receipt verification and the final certificate; the buyer's own cost is never measured | §7.1.4 redefines `T_auc` as submission opening to certificate acceptance; RQ7 measures certificate generation, verification and size |
| Only means of 5 restart averages; no tails | §7.1.5: 30 auctions × 5 restarts, median/IQR/p95/p99/CV, two-level bootstrap CIs, Mann–Whitney with Holm correction, Cliff's δ; Fig. CDF, Tab. latency |
| `k ≤ 20` only; `d` varied only for the offer proof; `w` only for the winner proof | RQ2 sweeps `k` to 100 (200 held out), and `d`, `w`, `|N|` end to end |
| "Cost of the affine encoding alone is not isolated" (§5.3) | RQ3: V3 direct-score variant + three ablations (V2/−tok, −xk, −in) + per-sub-phase spans |
| No per-party accounting (who pays) | RQ3 Tab. per-role CPU/RSS/traffic; analytic rounds per seller by rank |
| Message sizes only for receipts; `E ∈ [1.5, 3.5]` assumed | RQ4: every message type, per party, flights per round counted directly |
| Network delay only on the earlier backend | RQ5: full V2 on emulated RTT/jitter/loss/bandwidth and on a 5-region deployment; bracket measured |
| No concurrency, core scaling, memory, energy, money, edge hardware | RQ6 |
| 17 attack classes; no false-rejection, fuzzing, griefing or recovery data | RQ8: 30 classes, benign-fault campaign, Go fuzzing, griefing ratio, abort-and-rerun |
| Leakage only as an analytic formula (Eq. 27) | RQ9: exact and Monte Carlo leakage for linear vs bracket, repeated auctions, binary-search attack vs rank, affine layer vs observing backend, length/timing/distinguisher audits |
| Chain level: no contention, capacity, topology, SLA; no baselines | RQ10: topology- and load-driven simulator fed by the measured cost model; OPT/GREEDY/TTP/RAND baselines; price of privacy |
| Fig. 10 compares numbers from different papers ("context only") | RQ11: same-testbed baselines at 128-bit security |
| No guidance on parameter choice | §7.12 configuration profiles |
| No threats-to-validity discussion | §7.13 |

---

## 2. Results already established by the analysis

These numbers come from `analysis/opera_analytic.py`. They depend only on the
specification (tournament structure, Eq. 10, Eq. 27, mask distributions), so
they hold for any correct implementation. Several of them change what the paper
can claim.

1. **A bracket roughly doubles the leakage.** At `k=20` a linear tournament discloses
   9.7 bits (matches Eq. 27), a bracket 18.6 bits; at `k=100`, 20.7 vs 96.6 bits.
   The bracket's latency gain (19 → 5 sequential rounds) therefore has a privacy
   price. Section 5.3 and the old §7.8 currently present the bracket only as faster.
2. **Beacon order (control i) protects weak domains, not the leader.** A single
   corrupted seller recovers the *best* honest domain's score (`B_r=1000`) in a
   median of 12 auctions (8 with three colluders), against 10 under an
   adversarial order. A rank-10 domain needs about 540 auctions and the lowest
   about 1,600. So for the market leader, whose score is the most sensitive, only
   the comparison budget (control ii) helps.
3. **Repeated auctions.** With the beacon order the auctioneer knows 17% of pairwise
   orders after one auction, 38% after 5, 53% after 10, 90% after 60, and the full
   ranking after a median of about 344 auctions. If a corrupted admission authority
   picks the order adaptively, it gets the full ranking in a median of 9
   auctions (information-theoretic minimum: 4). The top three are known after 9
   (beacon) vs 3 (adaptive) auctions.
4. **The affine layer is weak defence in depth.** At `A_max=E_max=8`, `B_r=1000`, one
   masked input reveals 5.16 of the 9.97 bits of `S` (min-entropy leakage 7.28 bits).
   Both inputs of a round reveal 9.28 of the 10.69 bits of `S_i − S_j`. Raising the
   bounds to 32 cuts the single-input leakage to 2.09 bits. This needs a 16-bit
   minimum width, which the default `w=32` already covers, and 510 instead of 254
   BSGS steps.
5. **A possible timing channel.** Both sellers know `μ` and `η`, so any timing that
   depends on `v` (e.g. BSGS that stops early) reveals the opponent's score directly.
   With the default masks, corr(S, v) = 0.81. RQ9(e) measures this and the cost of
   constant-time extraction. This is a new, concrete item for the paper.
6. **Integer encoding has a fidelity cost.** On the synthetic workload (`k=20`,
   `d=6`), the winner differs from the real-valued policy in 5.9% of auctions at
   `B_r=1000`, but the mean score loss is only 0.058% (near-ties). At `B_r=63`
   (coarse scores, control iii), 21.9% differ and 10.1% are decided by the tie rule.
7. **Comparison work is uneven.** At `k=20` the best seller takes part in 10.4 rounds
   on average and the worst in 1.0, so the eventual winner bears most of the cost.
8. **The total-time model is not identifiable on its own.** In a fit of the total
   time only, `k·c₁` and `(k−1)·c₃` are collinear. The cost model therefore has to
   be fitted per phase from spans (implemented in `analysis/aggregate.py model`).

---

## 3. Experiment specifications

Configuration IDs refer to rows of `experiment_matrix.csv` (351 rows). The
priorities are P1 (needed for the core claims), P2 (strengthens the paper) and
P3 (optional or appendix).

### RQ1 Correctness and allocation fidelity (E1.x)
- **E1.1 random policies**: Ideal variants at `k∈{2,4,10,20}`, 1,250 instances each,
  1024-bit keys (the selection logic does not depend on key size). Full-proof V1/V2/V3
  at `k∈{2,4,10}`, 70 each. Random `d∈[1,20]`, integer weights, ranges, and increasing
  and decreasing normalisation maps.
- **E1.2 workload classes**: uniform, normal, skewed (Zipf 1.2), clustered (±1%,
  stresses the tie rule), correlated (ρ=0.5) and trace-derived.
- **E1.3 metamorphic relations M1–M5** (order invariance, positive rescaling,
  dominated-seller invariance, tie rule, monotonicity), 10,000 instances each.
- **E1.4 boundaries**: `k∈{0,1,2}`, `S=0`, `S=B_r`, `x=M`, all-equal scores, `w=w_min`
  (14 at the defaults) and `w_min−1`, which must be refused at setup.
- **E1.6 fidelity** (done, analytic). For the paper, optionally repeat it with the
  trace-derived workload.
- **Pass criterion**: zero mismatches. Any mismatch is a bug and must be fixed and
  regression-tested before other experiments run.

### RQ2 Latency and scalability (E2.x)
- **E2.1** `k∈{2,4,10,20,50,100}` × {V0, V1-16, V1-32, V2-32, V3-32}; `k=200` held out.
  Repetitions: 150 auctions at the default, 50 for `k≤20`, 15 for `k≥50`.
- **E2.2** `d∈{1,3,6,12,20}` and **E2.3** `w∈{14,16,24,32,48,64}`, both at `k=10`
  (per-round costs do not depend on `k`; the cost model carries them to `k=20`).
- **E2.4** `|N|∈{2048,3072,4096}`, plus V2-P.
- **Expected**: linear in `k`. The `w` slope is mostly the winner proof (V1 and V2 move in
  parallel), and the V2−V1 gap does not depend on `w`.
- **Model**: `aggregate.py model --family V2 --holdout <k=200 id>`. Report the
  phase coefficients, R², MAPE and the hold-out error.

### RQ3 Breakdown (E3.x)
- **E3.1 micro-benchmarks** at 2048/3072 bits, 1,000 repetitions, single core: exponentiations,
  multi-exponentiation, pairing, BSGS (early exit and constant time), Pedersen
  commitments, key generation, every proof (generation, verification, size) and the
  certificate.
- **E3.2 ablations** at `k=10`: V1-32, V2-32, V2/−tok, V2/−xk, V2/−in, V3-32, with every
  round sub-phase spanned (span names in §4).
- **E3.3 per-party accounting** on T2 (one process per party), V2-32, `k=20`.

### RQ4 Communication (E4.x)
- Sizes per message type for `d∈{6,20}` × `|N|∈{2048,3072}` (5 auctions is enough:
  sizes are deterministic after padding).
- Count flights per round as the number of sequential message hops on the critical
  path of one round, from the span timestamps. Cross-check against the RQ5 slope.
- Bandwidth caps `{10, 100, 1000, 10000}` Mb/s at `k=10`.

### RQ5 Wide area (E5.x)
- **E5.1** grid `k∈{4,10,20,50}` × `δ∈{0.3,1,10,50,100,200}` ms on T2, using
  `harness/netem.sh` on every party's interface (each direction adds δ/2).
- **E5.2** jitter `{0,10%}` × loss `{0,0.1,1}%` at δ=50 ms, `k=20`: p50 and p99, and timeouts.
- **E5.3** five regions (T3), `k∈{10,20}`. Record the measured RTT matrix and compare
  with the model.
- **E5.4** bracket `k∈{4,…,100}` × `δ∈{0.3,50,100}`, run only if the bracket is implemented.
  Otherwise report the model row of Tab. `eval-netmodel` and say it is a model.

### RQ6 Throughput and resources (E6.x)
- **E6.1** concurrency `c∈{1,…,32}`, 3 batches each: auctions/hour while p95 ≤ SLO.
  Plot latency as a separate panel or small multiple, not on a second axis.
- **E6.2** cores per party `p∈{1,2,4,8,16}`: speedup of offer verification, of one
  round, and end to end.
- **E6.3** one seller set in `m` concurrent auctions; **E6.4** ARM64 sellers;
  **E6.5** RAPL energy and cloud cost.

### RQ7 Verifiability, setup and audit (E7.x)
- Certificate generation, verification and size at `k∈{20,100}` (reuse E2.1 runs).
- Key generation + key-validity proof (generation and verification) at 2048/3072/4096 bits,
  including the public no-wrap check `gcd(N, ∏_{p≤Q} p) = 1`.
- Setup amortisation `{1,10,100,1000}`. State that sharing needs the joint-state
  analysis of §6.7.
- Audit state per auction (bytes the auctioneer must retain).

### RQ8 Robustness (E8.x)
- **E8.1** 30 classes (A01–A17 as before, A18–A30 new: cross-session replay, round
  replay, duplication/reordering/truncation, policy equivocation, dropped admitted
  offer, non-beacon order, selective abort, forged certificate, second offer,
  inconsistent opening inside Π_cmp, fuzzed encodings, invalid-offer flood,
  sub-timeout delay). Detection runs use 50 injections each at `k=4`; time-to-rejection
  uses 5 at `k=20`.
- **E8.2** benign faults: 200 honest auctions per profile (1% loss, 10% jitter, 2 s clock
  skew, restart between rounds, ARM seller). Report the false-rejection rate (FRR)
  against the timeout.
- **E8.3** `go test -fuzz` on every decoder and verifier for 24 CPU-hours. Report
  executions, coverage and crashers, and keep the crashers as regression tests.
- **E8.4** fraction `f` of sellers that abort, then rerun: completion time relative to honest.
  The griefing ratio is the verifier's CPU time per invalid offer over the attacker's
  CPU time per invalid offer.

### RQ9 Leakage (E9.x)
- **E9.1** analytic (done).
- **E9.2** length audit: 2,000 runs at `k=2` with random inputs. Any size that varies
  with the input is a finding.
- **E9.3** timing audit: 5,000 isolated round steps plus about 540 end-to-end rounds. Measure the
  MI between the arrival time of the opponent's commitment and `S` (k-NN estimator,
  e.g. KSG with k=3, permutation test for significance), for early-exit and
  constant-time extraction. **Log `v` and `S` only in these test runs.**
- **E9.4** distinguisher: two input distributions with the same leakage (e.g. swap two
  sellers' scores while keeping the winner and all round outcomes), 500 transcripts
  each. Train a gradient-boosted classifier on sizes, timings and public fields and
  report the AUC with a bootstrap CI.

### RQ10 Chain level (E10.x)
- Topologies: Waxman 50/100/200 and two research networks from the Topology Zoo. Link
  latency is 0.005 ms/km of great-circle distance.
- Load: Poisson arrivals at 0.25–2× saturation, exponential holding times, `L∈{2,3,4,6,8}`,
  a catalogue of 8 functions with CPU/memory/bandwidth demands, and finite domain capacity.
- Strategies: M0, M1, M2 with `R∈{0,1,2,3}`. Baselines: OPT (ILP, plaintext), GREEDY
  (same rule, plaintext), TTP (PPAS), RAND.
- Decision time comes from the fitted phase model and measured network term (not a constant).
- SLA: delivered QoS = offered ± 5% noise; 5% of domains overstate by 20%. Measure
  detection after opening the committed attributes.
- Report: acceptance ratio, feasibility, reruns, decision time p50/p95, end-to-end
  latency, SLA satisfaction, utilisation, price of privacy, and bits disclosed per request.

### RQ11 Baselines (E11.x)
- Same task (argmax of `k` weighted scores, `d=6`), same T2 hosts, 128-bit security,
  `k∈{4,10,20,50}`, LAN and 50 ms.
- Systems: PPAS-TTP, MP-SPDZ (semi-honest and malicious), two-server 2PC (ABY or MOTION),
  threshold FHE (Lattigo BFV), OPERA V2-32 and V3-32.
- Report the trust assumption and the disclosure next to the numbers.

---

## 4. Instrumentation

`harness/operabench` (Go, standard library only, tested) gives every party
process one `Recorder`, which writes CSV rows with this schema:

```
run_id, config_id, restart, auction, party, role, kind, name, round,
t_start_ns, wall_ns, cpu_user_ns, cpu_sys_ns, bytes_sent, bytes_recv,
msgs_sent, msgs_recv, rss_hwm_kb, heap_inuse_b, gc_pause_p99_ns, value, note
```

Use these **span names**, so that `aggregate.py` and the figures line up:

| Span | Party | Meaning |
|---|---|---|
| `auction.total` | buyer | submission opening → certificate accepted |
| `auction.offers` | auctioneer | opening → all offers verified and submissions closed |
| `offer.gen` / `offer.verify` | seller / auctioneer | per offer |
| `auction.admission` | admission authority | close → admitted set and order fixed |
| `auction.round` | auctioneer | one round, `round=t` |
| `round.token_gen`, `round.token_verify` | seller | step 3 |
| `round.crosskey_gen`, `round.crosskey_verify` | seller | step 3 |
| `round.pairing` | seller | recompute `Y^(t)` (step 3–4) |
| `round.extract` | seller | bounded DL (step 4) |
| `round.commit`, `round.inproof_gen`, `round.inproof_verify` | seller | step 4 |
| `round.compare`, `round.receipt_gen` | comparison | step 5 |
| `round.receipt_verify` | auctioneer | step 5 |
| `auction.verify` | auctioneer/buyer | receipt-chain verification |
| `auction.cert` / `cert.verify` | auctioneer / buyer | final certificate |
| `setup.session`, `setup.keygen`, `setup.keyproof_gen`, `setup.keyproof_verify` | all / seller / auctioneer | setup |

Traffic: call `TypeCounters.For("<type>").AddMessage(...)` in the message codec
for `offer, token, crosskey, commit, inproof, receipt, certificate, admission,
control`, and write them at the end of each auction with `WriteAll(rec, "msg.")`.
Wrap raw TCP connections in `CountingConn` to count on-wire bytes, TLS included.

Wiring sketch:

```go
rec, _ := operabench.NewRecorder(os.Getenv("OPERA_METRICS"), operabench.Context{
    RunID: runID, ConfigID: os.Getenv("OPERA_CONFIG"), Restart: restart,
    Party: name, Role: "seller"})
defer rec.Close()
rec.SetAuction(i)
done := rec.Span("round.extract", t)
v := extract(Y)            // the protocol step being timed
done()
rec.Resources("auction.end")
```

The simulator in `opera-sim/` already emits these spans, value rows and traffic
counters, in virtual time with measured CPU, so its logs and the prototype's go
through the same `aggregate.py` commands.

`Span` reads process-wide CPU time, so run **one party per process**, as T2 does.
Measure the instrumentation overhead once: run the default configuration with
`OPERA_METRICS` unset and set, and check that the difference is below 1%.

---

## 5. Statistics and analysis commands

```bash
python3 -I analysis/aggregate.py summary logs/*.csv --span auction.total > results/summary.csv
```

```bash
python3 -I analysis/aggregate.py compare logs/*.csv --pair E2.1-022:E2.1-016 --pair E2.1-028:E2.1-022
```

```bash
python3 -I analysis/aggregate.py model logs/*.csv --family V2 --holdout E2.1-031
```

```bash
python3 -I analysis/opera_analytic.py
```

```bash
python3 -I analysis/make_matrix.py
```

The `summary` command reports n, median, IQR, p95, p99, mean, CV, a two-level bootstrap CI and
the restart spread (max−min over mean, the draft's repeatability measure). The `compare` command
reports the median ratio with a CI, Mann–Whitney p (raw and Holm-adjusted) and Cliff's δ. The
`model` command fits each phase and reports the cross-validated MAPE and the hold-out error. It warns when a
term cannot be identified because a factor was not varied.

The aggregation and model code was checked on synthetic logs generated from a
known model: it recovered every coefficient and gave a 0.1% hold-out error. That
check is not part of the deliverable data.

---

## 6. Budget

`make_matrix.py` estimates the machine time of every configuration from the draft's
own timings (V2-32 ≈ 265 s per auction at `k=20`). **These are planning estimates
only.**

| Priority | Configurations | Est. machine-hours |
|---|---|---|
| P1 | 253 | ~199 |
| P2 | 92 | ~155 |
| P3 | 6 | ~36 |
| **Total** | **351** | **~390** |

The largest items are the `k≥50` points of E2.1 and the RTT grid of E5.1. T2
(4 hosts × 64 cores, 2 cores per party) runs about 5 configurations of `k=20` at
once, so P1 needs roughly 2 days of wall-clock time and P1+P2 roughly 3–4 days, since the T1, T3 and T4 runs do not share T2's parallelism. Run the
reference benchmark before and after every restart (drift ≤ 1%).

---

## 7. From results to final text

1. Replace every red `\tbd{}`. Re-run anything in blue (`\draft{}`) under the new
   protocol, and keep the old value only if it reproduces.
2. Re-read every sentence next to a replaced value and rewrite it if the data disagree
   (the result sentences are templates).
3. Regenerate the analytic macros if any default changes (`B_r`, `A_max`, `E_max`, `k`).
4. Replace literal cross-references (Section 5.3, Eq. (38), Table 1, Fig. 10, [9]) with
   the paper's `\ref`/`\cite` keys, and remove the colours from `\tbd` and `\draft`.
5. If the page budget is tight, move RQ6 and RQ11 details, the E8 catalogue table, and
   Tabs. `eval-factors` and `eval-metrics` to an appendix or the supplementary material. Keep RQ1, RQ2,
   RQ3, RQ8 summary, RQ9 and RQ10 in the main text.
6. Update the abstract, the contributions list (§1.1), the limitations, and Sections 5.3–5.4
   with findings 1, 2, 4 and 5 of §2 above.
