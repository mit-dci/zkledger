#!/usr/bin/env python3
"""Generate experiment_matrix.csv: one row per configuration to run.

Each row names an experiment (E<rq>.<n>), its testbed, all factor levels,
the number of auctions (or instances) and restarts, the priority, and a
PLANNING estimate of the compute time. The estimate is calibrated on the
draft's numbers (k=20, d=6, |N|=3072: V1-16 91.19 s, V1-32 119.45 s,
V2-32 248.43 s + 14.69 s receipt verification) and on simple scaling
assumptions listed in plan_estimate(); it is for budgeting only and must
never be reported as a result.

Usage:  python3 -I analysis/make_matrix.py   (writes ../experiment_matrix.csv)
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "experiment_matrix.csv")

COLS = ["config_id", "exp", "rq", "priority", "testbed", "version", "tournament",
        "k", "d", "w", "modulus_bits", "B_r", "A_max", "workload", "rtt_ms",
        "jitter_pct", "loss_pct", "bw_mbps", "cores", "concurrent", "seller_hw",
        "f_malicious_pct", "violation", "auctions_per_restart", "restarts",
        "metrics", "output", "est_s_per_auction", "est_cpu_hours", "notes"]

DEF = dict(testbed="T1", version="V2-32", tournament="LIN", k=20, d=6, w=32,
           modulus_bits=3072, B_r=1000, A_max=8, workload="uniform", rtt_ms=0.3,
           jitter_pct=0, loss_pct=0, bw_mbps=10000, cores=2, concurrent=1,
           seller_hw="x86", f_malicious_pct=0, violation="", notes="")

# repetition tiers: (auctions per restart, restarts)
FULL, MEDIUM, LIGHT = (30, 5), (10, 5), (5, 3)


def plan_estimate(r):
    """Seconds per auction, planning only (see module docstring)."""
    v, k, d, w = r["version"], int(r["k"]), int(r["d"]), int(r["w"])
    scale = {1024: 0.06, 2048: 0.33, 3072: 1.0, 4096: 2.37}[int(r["modulus_bits"])]
    if v.startswith("V0"):
        return 0.05
    t_off_verify = 0.22 * d            # auctioneer verifies k offers in sequence
    t_off_gen = 0.23 * d               # sellers generate in parallel
    base = v.split("-")[0].split("/")[0]
    t_v1 = 2.2 + 0.08 * w              # 16 -> 3.5 s, 32 -> 4.8 s per round
    t_round = {"V1": t_v1, "V2": t_v1 + 6.8, "V3": t_v1 + 1.5}.get(base, t_v1 + 6.8)
    if "/-" in v:                      # ablations remove part of the affine layer
        t_round -= 2.0
    if v.endswith("Ideal"):
        t_round = 0.6 if base == "V2" else 0.1
    rounds = k - 1 if r["tournament"] == "LIN" else (k - 1)  # same work, less depth
    t_verify = 0.77 * (k - 1)
    compute = scale * (k * t_off_verify + t_off_gen + rounds * t_round + t_verify + 3.0)
    if r["tournament"] == "BKT":       # parallel levels: depth ceil(log2 k)
        import math
        depth = math.ceil(math.log2(max(k, 2)))
        wall_rounds = depth * t_round * scale
        compute_wall = scale * (k * t_off_verify + t_off_gen + t_verify + 3.0) + wall_rounds
    else:
        depth = k - 1
        compute_wall = compute
    net = depth * 2.5 * float(r["rtt_ms"]) / 1000.0
    hw = 2.5 if r["seller_hw"] == "arm64" else 1.0
    conc = int(r["concurrent"])
    return compute_wall * hw * (1 + 0.15 * (conc - 1)) + net


rows = []


def add(exp, rq, prio, output, metrics, reps, **kw):
    r = dict(DEF)
    r.update(kw)
    r.update(exp=exp, rq=rq, priority=prio, output=output, metrics=metrics,
             auctions_per_restart=reps[0], restarts=reps[1])
    idx = sum(1 for x in rows if x["exp"] == exp) + 1
    r["config_id"] = "%s-%03d" % (exp, idx)
    if "est_s" in kw:
        est = kw["est_s"]
        r.pop("est_s")
    else:
        est = plan_estimate(r)
    r["est_s_per_auction"] = round(est, 1)
    n = reps[0] * reps[1] * int(r["concurrent"])
    r["est_cpu_hours"] = round(n * est / 3600.0, 2)
    rows.append(r)


# ---------------- RQ1 correctness ----------------
for v in ("V1-Ideal", "V2-Ideal"):
    for k in (2, 4, 10, 20):
        add("E1.1", "RQ1", "P1", "tab:eval-correct", "winner_match", (1250, 1),
            version=v, k=k, workload="random-policy", modulus_bits=1024,
            notes="logic test at 1024-bit keys; random d in [1,20], weights, ranges, maps")
for v in ("V1-32", "V2-32", "V3-32"):
    for k in (2, 4, 10):
        add("E1.1", "RQ1", "P1", "tab:eval-correct", "winner_match", (70, 1),
            version=v, k=k, workload="random-policy", notes="full proofs")
for wl in ("uniform", "normal", "skewed", "clustered", "correlated", "trace"):
    for v in ("V1-Ideal", "V2-Ideal", "V2-32"):
        add("E1.2", "RQ1", "P1", "tab:eval-correct", "winner_match",
            (1000, 1) if v.endswith("Ideal") else (20, 1), version=v, k=10, workload=wl,
            modulus_bits=1024 if v.endswith("Ideal") else 3072)
for rel in ("M1", "M2", "M3", "M4", "M5"):
    add("E1.3", "RQ1", "P1", "tab:eval-correct", "relation_holds", (10000, 1),
        version="V2-Ideal", k=4, workload="random-policy", modulus_bits=1024,
        notes="metamorphic %s; logic test at 1024-bit keys" % rel)
for v in ("V1-32", "V2-32", "V3-32"):
    add("E1.4", "RQ1", "P1", "tab:eval-correct", "winner_match|setup_reject", (50, 1),
        version=v, k=4, workload="boundary",
        notes="k in {0,1,2}, S=0, S=B_r, x=M, all-equal, w=w_min and w_min-1")
add("E1.5", "RQ1", "P2", "tab:eval-correct", "winner_match", (200, 1),
    version="V2-Ideal", tournament="BKT", k=20, workload="random-policy", modulus_bits=1024)
add("E1.6", "RQ1", "P1", "tab:eval-fidelity,fig:eval-fidelity", "agreement|regret|ties",
    (4000, 1), testbed="T5", version="analytic", est_s=0.0,
    notes="done: analysis/opera_analytic.py")

# ---------------- RQ2 latency and scalability ----------------
for v in ("V0", "V1-16", "V1-32", "V2-32", "V3-32"):
    for k in (2, 4, 10, 20, 50, 100):
        reps = FULL if (k == 20 and v == "V2-32") else (MEDIUM if k <= 20 else LIGHT)
        add("E2.1", "RQ2", "P1", "fig:eval-scale(a),tab:eval-latency,fig:eval-cdf",
            "T_auc|phase spans|cpu|rss|traffic|energy", reps, version=v, k=k)
add("E2.1", "RQ2", "P1", "eq:eval-model (hold-out)", "T_auc|phase spans", (3, 1),
    version="V2-32", k=200, notes="held-out cost-model validation")
for v in ("V1-32", "V2-32", "V3-32"):
    for d in (1, 3, 6, 12, 20):
        add("E2.2", "RQ2", "P1", "fig:eval-scale(b)", "T_auc|phase spans", MEDIUM,
            version=v, k=10, d=d)
for base in ("V1", "V2", "V3"):
    for w in (14, 16, 24, 32, 48, 64):
        add("E2.3", "RQ2", "P2", "fig:eval-scale(c)", "T_auc|phase spans", MEDIUM,
            version="%s-%d" % (base, w), k=10, w=w)
for v in ("V1-32", "V2-32", "V3-32"):
    for n in (2048, 3072, 4096):
        add("E2.4", "RQ2", "P2", "fig:eval-scale(d)", "T_auc|phase spans", MEDIUM,
            version=v, k=10, modulus_bits=n)
add("E2.4", "RQ2", "P2", "fig:eval-scale(d)", "T_auc|phase spans", MEDIUM,
    version="V2-P", k=10, est_s=15.0, notes="prime-order backend, outside Thm 1")

# ---------------- RQ3 breakdown ----------------
for n in (2048, 3072):
    add("E3.1", "RQ3", "P1", "tab:eval-micro", "gen_ms|verify_ms|size_B", (1000, 1),
        version="micro", modulus_bits=n, est_s=0.5,
        notes="exp, multiexp, pairing, BSGS, Pedersen, keygen, all proofs, certificate")
for v in ("V1-32", "V2-32", "V2/-tok", "V2/-xk", "V2/-in", "V3-32"):
    add("E3.2", "RQ3", "P1", "fig:eval-phase", "round sub-phase spans", MEDIUM,
        version=v, k=10)
add("E3.3", "RQ3", "P1", "tab:eval-party", "per-party cpu|rss|traffic", FULL,
    testbed="T2", version="V2-32", k=20, notes="one process per party")

# ---------------- RQ4 communication ----------------
for d in (6, 20):
    for n in (2048, 3072):
        add("E4.1", "RQ4", "P1", "tab:eval-msg", "bytes per message type", (5, 1),
            testbed="T2", version="V2-32", k=4, d=d, modulus_bits=n)
add("E4.1", "RQ4", "P1", "fig:eval-comm", "flights per round E", (5, 1),
    testbed="T2", version="V3-32", k=4)
for bw in (10, 100, 1000, 10000):
    add("E4.2", "RQ4", "P2", "fig:eval-comm,text", "T_auc", LIGHT, testbed="T2",
        version="V2-32", k=10, bw_mbps=bw)

# ---------------- RQ5 wide area ----------------
for k in (4, 10, 20, 50):
    for rtt in (0.3, 1, 10, 50, 100, 200):
        add("E5.1", "RQ5", "P1", "fig:eval-net(a)", "T_auc|delta_T_RTT|flights", LIGHT,
            testbed="T2", version="V2-32", k=k, rtt_ms=rtt)
for jit in (0, 10):
    for loss in (0, 0.1, 1):
        add("E5.2", "RQ5", "P2", "fig:eval-net(b)", "p50|p99 T_auc|timeouts", MEDIUM,
            testbed="T2", version="V2-32", k=20, rtt_ms=50, jitter_pct=jit, loss_pct=loss)
for k in (10, 20):
    add("E5.3", "RQ5", "P2", "fig:eval-net(b) markers", "T_auc|RTT matrix", MEDIUM,
        testbed="T3", version="V2-32", k=k, rtt_ms=150, notes="five regions; rtt_ms is nominal")
for k in (4, 10, 20, 50, 100):
    for rtt in (0.3, 50, 100):
        add("E5.4", "RQ5", "P2", "tab:eval-netmodel,text", "T_auc", LIGHT, testbed="T2",
            version="V2-32", tournament="BKT", k=k, rtt_ms=rtt)

# ---------------- RQ6 throughput and resources ----------------
for c in (1, 2, 4, 8, 16, 32):
    add("E6.1", "RQ6", "P2", "fig:eval-throughput(a)", "throughput|p95|auc cpu", (1, 3),
        testbed="T2", version="V2-32", k=10, concurrent=c, notes="3 batches of c concurrent auctions")
for p in (1, 2, 4, 8, 16):
    add("E6.2", "RQ6", "P2", "fig:eval-throughput(b)", "speedup per phase", LIGHT,
        testbed="T2", version="V2-32", k=10, cores=p)
for m in (1, 2, 4, 6):
    add("E6.3", "RQ6", "P3", "text", "seller round time", LIGHT, testbed="T2",
        version="V2-32", k=10, concurrent=m, notes="one seller set shared by m auctions")
add("E6.4", "RQ6", "P3", "tab:eval-resource", "seller cpu|rss|energy", LIGHT,
    testbed="T4", version="V2-32", k=10, seller_hw="arm64")
add("E6.5", "RQ6", "P2", "tab:eval-resource", "RAPL energy|cost", MEDIUM,
    testbed="T1", version="V2-32", k=20, notes="can share runs with E2.1 if RAPL is enabled")

# ---------------- RQ7 verifiability and setup ----------------
for k in (20, 100):
    add("E7.1", "RQ7", "P1", "tab:eval-verify", "chain verify|cert gen|cert verify|cert size",
        LIGHT, version="V2-32", k=k, notes="reuse E2.1 runs; listed for traceability")
for n in (2048, 3072, 4096):
    add("E7.2", "RQ7", "P1", "tab:eval-micro,tab:eval-verify", "keygen|validity proof gen/verify",
        (100, 1), version="micro", modulus_bits=n, est_s=8.0)
for share in (1, 10, 100, 1000):
    add("E7.3", "RQ7", "P2", "tab:eval-verify", "setup per auction", (10, 1),
        version="micro", est_s=6.0, notes="auctions per setup = %d" % share)

# ---------------- RQ8 robustness ----------------
for i in range(1, 31):
    vid = "A%02d" % i
    add("E8.1", "RQ8", "P1", "tab:eval-attacks", "rejected|attributed|TTR|waste",
        (50, 1), testbed="T2", version="V2-32" if i not in (99,) else "V1-32", k=4,
        violation=vid, notes="detection at k=4")
    add("E8.1", "RQ8", "P1", "tab:eval-attacks", "TTR|waste", (5, 1), testbed="T2",
        version="V2-32", k=20, violation=vid, notes="time to rejection at k=20")
for prof in ("loss1", "jitter10", "skew2s", "restart", "arm-seller"):
    add("E8.2", "RQ8", "P2", "fig:eval-robust(a)", "false rejections|timeouts", (200, 1),
        testbed="T2", version="V2-32", k=4, rtt_ms=50, notes="benign profile " + prof)
add("E8.3", "RQ8", "P3", "text", "execs|coverage|crashes", (1, 1), testbed="T1",
    version="fuzz", est_s=24 * 3600.0, notes="go test -fuzz on decoders/verifiers")
for f in (0, 5, 10, 25, 50):
    add("E8.4", "RQ8", "P2", "fig:eval-robust(b)", "completion time|reruns", LIGHT,
        testbed="T2", version="V2-32", k=20, f_malicious_pct=f)

# ---------------- RQ9 leakage ----------------
add("E9.1", "RQ9", "P1", "tab:eval-leak-tour,fig:eval-leak-single,fig:eval-leak-repeated,"
    "fig:eval-binsearch,tab:eval-affine,fig:eval-affine", "bits|pairs|N_rec|I(S;v)",
    (1, 1), testbed="T5", version="analytic", est_s=60.0, notes="done: analysis/opera_analytic.py")
add("E9.2", "RQ9", "P2", "text (e1)", "size variance per message type", (2000, 1),
    testbed="T1", version="V2-32", k=2)
add("E9.3", "RQ9", "P1", "text (e2)", "timing MI (early-exit vs constant-time)", (5000, 1),
    testbed="T1", version="round-micro", k=2, est_s=1.0,
    notes="round step in isolation; confirm with 500 end-to-end rounds")
add("E9.3", "RQ9", "P1", "text (e2)", "timing MI end to end", (60, 1), testbed="T2",
    version="V2-32", k=10, notes="9 rounds per auction -> ~540 rounds")
add("E9.4", "RQ9", "P2", "text (e3)", "distinguisher AUC", (500, 2), testbed="T1",
    version="V2-32", k=4, notes="two input distributions with equal leakage")

# ---------------- RQ10 chain level ----------------
for topo in ("waxman50", "waxman100", "waxman200", "zoo-A", "zoo-B"):
    for L in (2, 3, 4, 6, 8):
        add("E10.1", "RQ10", "P1", "fig:eval-chain,tab:eval-chain",
            "AR|FR|reruns|T_dec|SLA|PoP|bits", (2000, 5), testbed="T5", version="sim",
            est_s=0.05, notes="topology=%s L=%d; load sweep 0.25-2x; M0/M1/M2/OPT/GREEDY/TTP/RAND" % (topo, L))

# ---------------- RQ11 baselines ----------------
for sysname, est in (("PPAS-TTP", 5.0), ("MP-SPDZ-sh", 8.0), ("MP-SPDZ-mal", 60.0),
                     ("2PC-ABY", 4.0), ("ThFHE-Lattigo", 15.0)):
    for k in (4, 10, 20, 50):
        for rtt in (0.3, 50):
            add("E11.1", "RQ11", "P1" if sysname != "MP-SPDZ-mal" else "P2",
                "tab:eval-baselines", "T|bytes|rounds", LIGHT, testbed="T2",
                version=sysname, k=k, rtt_ms=rtt, est_s=est * k / 20.0 + 2.5 * k * rtt / 1000.0,
                notes="same task: argmax of k weighted scores, d=6, 128-bit")

with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=COLS)
    w.writeheader()
    for r in rows:
        w.writerow({c: r.get(c, "") for c in COLS})

# summary
by = {}
for r in rows:
    key = (r["rq"], r["priority"])
    n, h = by.get(key, (0, 0.0))
    by[key] = (n + 1, h + float(r["est_cpu_hours"]))
tot = sum(h for _, h in by.values())
print("wrote %s: %d configurations" % (OUT, len(rows)))
print("%-5s %-3s %6s %10s" % ("RQ", "P", "configs", "est. hours"))
for (rq, p), (n, h) in sorted(by.items(), key=lambda x: (int(x[0][0][2:]), x[0][1])):
    print("%-5s %-3s %6d %10.1f" % (rq, p, n, h))
for p in ("P1", "P2", "P3"):
    print("total %s: %.0f h" % (p, sum(h for (rq, pp), (n, h) in by.items() if pp == p)))
print("total: %.0f machine-hours (planning estimate only)" % tot)
