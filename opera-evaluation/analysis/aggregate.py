#!/usr/bin/env python3
"""Aggregate operabench CSV logs into the statistics of Section 7.1.5.

Sub-commands
  summary  per configuration: n, median, IQR, p95, p99, CV and a two-level
           (restart, auction) bootstrap 95% CI of the median, for one span.
  compare  two configurations: ratio of medians with bootstrap CI,
           Mann-Whitney U, Cliff's delta; several pairs get Holm correction.
  model    fit the phase models of the cost model (Eq. eval-model) and
           validate the predicted total against the measured total
           (leave-one-level-out MAPE and an optional held-out config).

Input: one or more CSV files with operabench.Header columns, plus
experiment_matrix.csv for the factor levels of each config_id.

Examples
  python3 -I analysis/aggregate.py summary logs/*.csv --span auction.total
  python3 -I analysis/aggregate.py compare logs/*.csv --pair E2.1-019:E2.1-013
  python3 -I analysis/aggregate.py model logs/*.csv --family V2 --holdout E2.1-031
"""
import argparse
import csv
import glob
import os
import re
import sys
from collections import defaultdict

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
MATRIX = os.path.join(os.path.dirname(HERE), "experiment_matrix.csv")


# ------------------------------------------------------------------ input
def load_rows(paths):
    rows = []
    for pat in paths:
        for p in sorted(glob.glob(pat)) or [pat]:
            with open(p, newline="") as f:
                rows.extend(csv.DictReader(f))
    return rows


def load_matrix(path=MATRIX):
    with open(path, newline="") as f:
        return {r["config_id"]: r for r in csv.DictReader(f)}


def span_samples(rows, span, role=None):
    """{config_id: {restart: [seconds per auction]}} for one span name.

    If several rows exist per (config, restart, auction) -- e.g. one per
    round -- they are summed, which gives the per-auction total of a phase.
    """
    acc = defaultdict(float)
    for r in rows:
        if r.get("kind") != "span" or r.get("name") != span:
            continue
        if role and r.get("role") != role:
            continue
        key = (r["config_id"], int(r["restart"] or 0), int(r["auction"] or 0), r.get("party", ""))
        acc[key] += int(r["wall_ns"] or 0) / 1e9
    out = defaultdict(lambda: defaultdict(list))
    # one value per auction: take the max over parties (critical path)
    per_auction = defaultdict(float)
    for (cfg, rs, a, _party), v in acc.items():
        per_auction[(cfg, rs, a)] = max(per_auction[(cfg, rs, a)], v)
    for (cfg, rs, a), v in per_auction.items():
        out[cfg][rs].append(v)
    return out


# ------------------------------------------------------------- statistics
def hier_bootstrap(groups, stat=np.median, n_boot=10000, seed=1):
    """Two-level bootstrap: resample restarts, then auctions within each."""
    rng = np.random.default_rng(seed)
    groups = [np.asarray(g, dtype=float) for g in groups if len(g)]
    if not groups:
        return float("nan"), float("nan")
    est = np.empty(n_boot)
    for b in range(n_boot):
        pick = rng.integers(len(groups), size=len(groups))
        sample = np.concatenate([groups[i][rng.integers(len(groups[i]), size=len(groups[i]))]
                                 for i in pick])
        est[b] = stat(sample)
    return float(np.percentile(est, 2.5)), float(np.percentile(est, 97.5))


def describe(by_restart, n_boot):
    groups = [v for _, v in sorted(by_restart.items())]
    x = np.concatenate([np.asarray(g, float) for g in groups])
    lo, hi = hier_bootstrap(groups, n_boot=n_boot)
    restart_medians = [float(np.median(g)) for g in groups]
    rep = ((max(restart_medians) - min(restart_medians)) / float(np.mean(restart_medians))
           if len(groups) > 1 else 0.0)
    return dict(n=len(x), restarts=len(groups), median=float(np.median(x)),
                q1=float(np.percentile(x, 25)), q3=float(np.percentile(x, 75)),
                p95=float(np.percentile(x, 95)), p99=float(np.percentile(x, 99)),
                mean=float(x.mean()), cv=float(x.std(ddof=1) / x.mean()) if len(x) > 1 else 0.0,
                ci_lo=lo, ci_hi=hi, restart_spread=rep)


def cliffs_delta(a, b):
    a, b = np.asarray(a, float), np.asarray(b, float)
    gt = (a[:, None] > b[None, :]).sum()
    lt = (a[:, None] < b[None, :]).sum()
    return float((gt - lt) / (len(a) * len(b)))


def holm(pvals):
    order = np.argsort(pvals)
    m = len(pvals)
    adj = np.empty(m)
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj.tolist()


def ratio_ci(ga, gb, n_boot=10000, seed=2):
    rng = np.random.default_rng(seed)
    ga = [np.asarray(g, float) for g in ga]
    gb = [np.asarray(g, float) for g in gb]

    def draw(groups):
        pick = rng.integers(len(groups), size=len(groups))
        return np.concatenate([groups[i][rng.integers(len(groups[i]), size=len(groups[i]))]
                               for i in pick])
    r = np.array([np.median(draw(ga)) / np.median(draw(gb)) for _ in range(n_boot)])
    return float(np.percentile(r, 2.5)), float(np.percentile(r, 97.5))


# ----------------------------------------------------------------- model
def family(version):
    """'V2-32' -> 'V2'; ablations, Ideal and V2-P variants are their own family."""
    m = re.fullmatch(r"(V\d)-(\d+)", version)
    return m.group(1) if m else version


QUIET = {"on": False}


def ols(X, y, names=None):
    X, y = np.asarray(X, float), np.asarray(y, float)
    rank = np.linalg.matrix_rank(X)
    if rank < X.shape[1] and not QUIET["on"]:
        print("  warning: design for terms %s is rank-deficient (rank %d < %d); "
              "add configurations that vary the missing factor (d: E2.2, w: E2.3)"
              % (",".join(names or []), rank, X.shape[1]), file=sys.stderr)
    beta, *_ = np.linalg.lstsq(X, y, rcond=None)
    resid = y - X @ beta
    dof = max(1, len(y) - X.shape[1])
    s2 = float(resid @ resid) / dof
    cov = s2 * np.linalg.pinv(X.T @ X)
    se = np.sqrt(np.clip(np.diag(cov), 0, None))
    ss_tot = float(((y - y.mean()) ** 2).sum())
    r2 = 1 - float(resid @ resid) / ss_tot if ss_tot > 0 else float("nan")
    return beta, se, r2


def fit_phase_models(rows, matrix, fam, configs=None):
    """Per-phase fits on configuration medians.

    T_offer  = a0 + k*(a1 + a2*d)       span 'auction.offers'
    T_round  = b0 + b1*w                span 'auction.round' (per round)
    T_verify = v0 + v1*(k-1)            span 'auction.verify'
    T_cert   = c0 + c1*k                span 'auction.cert'
    total    = T_offer + (k-1)*T_round + T_verify + T_cert
    """
    def med(span, per_round=False):
        out = {}
        for cfg, by in span_samples(rows, span).items():
            if configs is not None and cfg not in configs:
                continue
            m = matrix.get(cfg)
            if not m or family(m["version"]) != fam:
                continue
            x = np.concatenate([np.asarray(v, float) for v in by.values()])
            v = float(np.median(x))
            if per_round:
                v /= max(1, int(m["k"]) - 1)
            out[cfg] = (m, v)
        return out

    fits = {}
    off = med("auction.offers")
    if off:
        X = [[1, int(m["k"]), int(m["k"]) * int(m["d"])] for m, _ in off.values()]
        fits["offer"] = ols(X, [v for _, v in off.values()], ("a0", "a1", "a2")) + (("a0", "a1", "a2"),)
    rnd = med("auction.round")   # summed over rounds -> divide by k-1
    rnd = {c: (m, v / max(1, int(m["k"]) - 1)) for c, (m, v) in rnd.items()}
    if rnd:
        X = [[1, int(m["w"])] for m, _ in rnd.values()]
        fits["round"] = ols(X, [v for _, v in rnd.values()], ("b0", "b1")) + (("b0", "b1"),)
    ver = med("auction.verify")
    if ver:
        X = [[1, int(m["k"]) - 1] for m, _ in ver.values()]
        fits["verify"] = ols(X, [v for _, v in ver.values()], ("v0", "v1")) + (("v0", "v1"),)
    cert = med("auction.cert")
    if cert:
        X = [[1, int(m["k"])] for m, _ in cert.values()]
        fits["cert"] = ols(X, [v for _, v in cert.values()], ("c0", "c1")) + (("c0", "c1"),)
    return fits


def predict_total(fits, m):
    k, d, w = int(m["k"]), int(m["d"]), int(m["w"])
    t = 0.0
    if "offer" in fits:
        b = fits["offer"][0]
        t += b[0] + k * b[1] + k * d * b[2]
    if "round" in fits:
        b = fits["round"][0]
        t += (k - 1) * (b[0] + b[1] * w)
    if "verify" in fits:
        b = fits["verify"][0]
        t += b[0] + b[1] * (k - 1)
    if "cert" in fits:
        b = fits["cert"][0]
        t += b[0] + b[1] * k
    return t


# ------------------------------------------------------------- commands
def cmd_summary(a):
    rows = load_rows(a.logs)
    data = span_samples(rows, a.span, a.role)
    w = csv.writer(sys.stdout)
    w.writerow(["config_id", "n", "restarts", "median", "q1", "q3", "p95", "p99",
                "mean", "cv", "ci_lo", "ci_hi", "restart_spread"])
    for cfg in sorted(data):
        s = describe(data[cfg], a.n_boot)
        w.writerow([cfg] + ["%.6g" % s[k] if isinstance(s[k], float) else s[k]
                            for k in ("n", "restarts", "median", "q1", "q3", "p95", "p99",
                                      "mean", "cv", "ci_lo", "ci_hi", "restart_spread")])


def cmd_compare(a):
    from scipy.stats import mannwhitneyu
    rows = load_rows(a.logs)
    data = span_samples(rows, a.span, a.role)
    res = []
    for pair in a.pair:
        x, y = pair.split(":")
        gx = [v for _, v in sorted(data[x].items())]
        gy = [v for _, v in sorted(data[y].items())]
        fx, fy = np.concatenate(gx), np.concatenate(gy)
        p = mannwhitneyu(fx, fy, alternative="two-sided").pvalue
        lo, hi = ratio_ci(gx, gy, n_boot=a.n_boot)
        res.append([x, y, float(np.median(fx) / np.median(fy)), lo, hi,
                    float(p), cliffs_delta(fx, fy)])
    adj = holm([r[5] for r in res])
    w = csv.writer(sys.stdout)
    w.writerow(["a", "b", "median_ratio", "ci_lo", "ci_hi", "p", "p_holm", "cliffs_delta"])
    for r, pa in zip(res, adj):
        w.writerow([r[0], r[1], "%.4g" % r[2], "%.4g" % r[3], "%.4g" % r[4],
                    "%.3g" % r[5], "%.3g" % pa, "%.3f" % r[6]])


def cmd_model(a):
    rows = load_rows(a.logs)
    matrix = load_matrix(a.matrix)
    holdout = set(a.holdout or [])
    tot = {c: np.median(np.concatenate([np.asarray(v, float) for v in by.values()]))
           for c, by in span_samples(rows, "auction.total").items()
           if c in matrix and family(matrix[c]["version"]) == a.family
           and int(matrix[c]["modulus_bits"]) == a.modulus}
    train = [c for c in tot if c not in holdout]
    fits = fit_phase_models(rows, matrix, a.family, configs=set(train))
    print("phase fits for %s, %d-bit (coefficient ± 95%% half-width; R^2):" % (a.family, a.modulus))
    for phase, (beta, se, r2, names) in fits.items():
        terms = ", ".join("%s=%.4g±%.2g" % (n, b, 1.96 * s) for n, b, s in zip(names, beta, se))
        print("  %-6s %s; R2=%.4f" % (phase, terms, r2))
    # leave-one-k-level-out MAPE on the k sweep (default d and w); the d and
    # w sweeps always stay in the training set so every term stays identifiable
    errs = []
    dd, dw = a.default_d, a.default_w
    sweep = [c for c in train if int(matrix[c]["d"]) == dd and int(matrix[c]["w"]) == dw]
    QUIET["on"] = True
    for lv in sorted({int(matrix[c]["k"]) for c in sweep}):
        te = [c for c in sweep if int(matrix[c]["k"]) == lv]
        f = fit_phase_models(rows, matrix, a.family, configs=set(train) - set(te))
        for c in te:
            errs.append(abs(predict_total(f, matrix[c]) - tot[c]) / tot[c])
    QUIET["on"] = False
    if errs:
        print("leave-one-k-level-out MAPE: %.2f%% over %d configs" % (100 * np.mean(errs), len(errs)))
    for c in holdout:
        if c in tot:
            pred = predict_total(fits, matrix[c])
            print("held-out %s (k=%s): predicted %.1f s, measured %.1f s, error %.1f%%"
                  % (c, matrix[c]["k"], pred, tot[c], 100 * (pred - tot[c]) / tot[c]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("summary", "compare", "model"):
        p = sub.add_parser(name)
        p.add_argument("logs", nargs="+")
        p.add_argument("--span", default="auction.total")
        p.add_argument("--role", default=None)
        p.add_argument("--n-boot", type=int, default=10000)
        p.add_argument("--matrix", default=MATRIX)
        if name == "compare":
            p.add_argument("--pair", action="append", required=True, help="cfgA:cfgB")
        if name == "model":
            p.add_argument("--family", default="V2", help="V1, V2 or V3 (all widths)")
            p.add_argument("--modulus", type=int, default=3072)
            p.add_argument("--default-d", type=int, default=6)
            p.add_argument("--default-w", type=int, default=32)
            p.add_argument("--holdout", action="append")
    a = ap.parse_args()
    {"summary": cmd_summary, "compare": cmd_compare, "model": cmd_model}[a.cmd](a)


if __name__ == "__main__":
    main()
