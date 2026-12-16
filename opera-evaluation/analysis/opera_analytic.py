#!/usr/bin/env python3
"""Analytic and Monte Carlo quantities for the redesigned OPERA evaluation.

Every number produced here depends only on the protocol *specification*
(the linear/bracket tournament structure, Eq. (10), Eq. (27), the mask
distributions of Section 5.2 step 3) and on explicitly stated synthetic
workloads. Nothing here is a measurement of the Go prototype: measured
quantities stay as placeholders in evaluation.tex until the experiments run.

Outputs (paths relative to the opera-evaluation directory):
  generated/analytic_values.tex   LaTeX macros used in evaluation.tex
  generated/tab_*.tex             table bodies \\input by evaluation.tex
  generated/analytic_results.json all raw values
  figures/fig_*.pdf               analytic figures

Usage:  python3 -I analysis/opera_analytic.py [--quick]
"""
import argparse
import itertools
import json
import math
import os
from collections import Counter

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GEN = os.path.join(ROOT, "generated")
FIG = os.path.join(ROOT, "figures")

# Default parameters of the draft (Sections 7.1, 7.4.2).
K_DEFAULT = 20
B_DEFAULT = 1000
A_DEFAULT = 8
E_DEFAULT = 8


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def h2(p):
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1 - p) * math.log2(1 - p)


def entropy_of_counts(counter):
    n = sum(counter.values())
    return -sum(c / n * math.log2(c / n) for c in counter.values())


def log2_factorial(k):
    return math.lgamma(k + 1) / math.log(2)


def linear_play(order_scores):
    """Linear tournament on scores listed in tournament order.

    Returns (bits, edges) where edges are (winner_pos, loser_pos) pairs
    over positions in the order. Distinct scores assumed.
    """
    inc = 0
    bits, edges = [], []
    for t in range(1, len(order_scores)):
        if order_scores[t] > order_scores[inc]:
            bits.append(1)
            edges.append((t, inc))
            inc = t
        else:
            bits.append(0)
            edges.append((inc, t))
    return bits, edges


def bracket_play(order_scores):
    """Balanced single-elimination bracket (left half = ceil(n/2))."""
    bits, edges = [], []

    def play(lo, hi):
        if hi - lo == 1:
            return lo
        mid = lo + (hi - lo + 1) // 2
        a = play(lo, mid)
        b = play(mid, hi)
        if order_scores[a] > order_scores[b]:
            bits.append(1)
            edges.append((a, b))
            return a
        bits.append(0)
        edges.append((b, a))
        return b

    play(0, len(order_scores))
    return bits, edges


def linear_entropy(k):
    return sum(h2(1.0 / t) for t in range(2, k + 1))


def bracket_entropy(n):
    """Exact outcome entropy of a balanced bracket under a uniform order.

    The winner of a sub-bracket of size a is uniform over it, so a match
    between sub-brackets of sizes a and b is won by the left side with
    probability a/(a+b), independently of all other matches.
    """
    if n <= 1:
        return 0.0
    a = (n + 1) // 2
    b = n - a
    return bracket_entropy(a) + bracket_entropy(b) + h2(a / n)


def close(r):
    """Transitive closure of a boolean 'beats' relation (repeated squaring)."""
    while True:
        ri = r.astype(np.int32)
        r2 = r | ((ri @ ri) > 0)
        if (r2 == r).all():
            return r
        r = r2


def closure_fraction(k, edges, r=None):
    """Fraction of the k(k-1)/2 pairs whose order follows from edges.

    If r (an existing closed relation) is given, edges are added to it.
    """
    r = np.zeros((k, k), dtype=bool) if r is None else r.copy()
    for w, l in edges:
        r[w, l] = True
    r = close(r)
    comparable = r | r.T
    return comparable[np.triu_indices(k, 1)].mean(), r


# --------------------------------------------------------------------------
# A. single-auction outcome leakage (auctioneer view)
# --------------------------------------------------------------------------
def single_auction_leakage(rng, ks, trials):
    rows = []
    for k in ks:
        lin_frac, bkt_frac = [], []
        for _ in range(trials):
            s = rng.permutation(k)
            _, e = linear_play(s)
            lin_frac.append(closure_fraction(k, e)[0])
            _, e = bracket_play(s)
            bkt_frac.append(closure_fraction(k, e)[0])
        hl, hb, hf = linear_entropy(k), bracket_entropy(k), log2_factorial(k)
        rows.append(dict(
            k=k,
            H_linear=hl,
            H_bracket=hb,
            H_ranking=hf,
            residual_linear=hf - hl,
            residual_bracket=hf - hb,
            changes_linear=sum(1.0 / t for t in range(2, k + 1)),
            pairs_linear=float(np.mean(lin_frac)),
            pairs_bracket=float(np.mean(bkt_frac)),
            depth_linear=k - 1,
            depth_bracket=math.ceil(math.log2(k)) if k > 1 else 0,
        ))
    return rows


def verify_entropy_by_enumeration(ks=(5, 6, 7, 8)):
    """Exhaustive check of the closed forms used above."""
    out = []
    for k in ks:
        cl, cb = Counter(), Counter()
        for perm in itertools.permutations(range(k)):
            cl[tuple(linear_play(perm)[0])] += 1
            cb[tuple(bracket_play(perm)[0])] += 1
        out.append(dict(k=k,
                        linear_enum=entropy_of_counts(cl),
                        linear_formula=linear_entropy(k),
                        bracket_enum=entropy_of_counts(cb),
                        bracket_formula=bracket_entropy(k)))
    for row in out:
        assert abs(row["linear_enum"] - row["linear_formula"]) < 1e-9, row
        assert abs(row["bracket_enum"] - row["bracket_formula"]) < 1e-9, row
    return out


def rounds_by_rank(rng, k, trials):
    """Mean number of comparison rounds a seller of each rank takes part in.

    Linear tournament, uniform order, distinct scores; rank 1 = best.
    """
    tot = np.zeros(k)
    for _ in range(trials):
        s = rng.permutation(k)          # s[pos] = score; rank = k - score
        _, e = linear_play(s)
        for w, l in e:
            tot[k - 1 - s[w]] += 1
            tot[k - 1 - s[l]] += 1
    return (tot / trials).tolist()


# --------------------------------------------------------------------------
# B. repeated auctions over stable sellers (auctioneer accumulates)
# --------------------------------------------------------------------------
def random_linear_extension_ascending(k, r, rng):
    """Random topological order with known-lower sellers first.

    r[a, b] = True means a is known to beat b.
    """
    rem = np.ones(k, dtype=bool)
    order = []
    for _ in range(k):
        # minimal elements: no remaining element is known to be below them
        cands = np.flatnonzero(rem & ~(r & rem[None, :]).any(axis=1))
        v = int(cands[rng.integers(len(cands))])
        order.append(v)
        rem[v] = False
    return np.array(order)


def repeated_auctions(rng, k, m_max, trials, top_q=3):
    """Fraction of pairwise orders known after m auctions.

    beacon: fresh uniform order per auction (control (i) of Section 5.4);
    adaptive: a corrupted admission authority orders sellers by a random
              ascending linear extension of what it already knows.
    """
    curves = {"beacon": np.zeros(m_max), "adaptive": np.zeros(m_max)}
    first_full = {"beacon": [], "adaptive": []}
    first_topq = {"beacon": [], "adaptive": []}
    for _ in range(trials):
        scores = rng.permutation(k)  # stable true scores (distinct)
        rank_order = np.argsort(-scores)
        top = set(rank_order[:top_q].tolist())
        for mode in ("beacon", "adaptive"):
            r = np.zeros((k, k), dtype=bool)
            full_at, topq_at = None, None
            for m in range(m_max):
                if mode == "beacon":
                    order = rng.permutation(k)
                else:
                    order = random_linear_extension_ascending(k, r, rng)
                s = scores[order]
                _, e = linear_play(s)
                frac, r = closure_fraction(k, [(order[w], order[l]) for w, l in e], r)
                curves[mode][m] += frac
                comp = r | r.T
                if topq_at is None and all(comp[v].sum() == k - 1 for v in top):
                    topq_at = m + 1
                if full_at is None and frac >= 1.0 - 1e-12:
                    full_at = m + 1
                if full_at is not None:
                    curves[mode][m + 1:] += 1.0
                    break
            first_full[mode].append(full_at if full_at else np.inf)
            first_topq[mode].append(topq_at if topq_at else np.inf)
    for mode in curves:
        curves[mode] /= trials
    summary = {}
    for mode in curves:
        ff = np.array(first_full[mode], dtype=float)
        tq = np.array(first_topq[mode], dtype=float)
        # censored runs count as > m_max, so the median is exact whenever
        # at least half of the runs finished within the horizon
        med_ff, med_tq = float(np.median(ff)), float(np.median(tq))
        summary[mode] = dict(
            median_full=med_ff if np.isfinite(med_ff) else None,
            frac_full_within_max=float(np.isfinite(ff).mean()),
            median_topq=med_tq if np.isfinite(med_tq) else None,
            frac_after_1=float(curves[mode][0]),
            frac_after_5=float(curves[mode][4]),
            frac_after_10=float(curves[mode][9]),
            m90=int(np.argmax(curves[mode] >= 0.9) + 1) if (curves[mode] >= 0.9).any() else None,
        )
    lower = math.ceil(log2_factorial(k) / (k - 1))
    return curves, summary, lower


# --------------------------------------------------------------------------
# C. corrupted-seller binary search on an honest score
# --------------------------------------------------------------------------
def bisection_attack(rng, k, B, target_rank, n_attackers, trials, cap):
    """Auctions until corrupted sellers learn an honest target's score.

    k sellers in total: n_attackers corrupted, k - n_attackers honest with
    i.i.d. uniform scores on {0..B}; the target is the honest seller with the
    given rank among honest sellers (1 = best). Corrupted sellers commit to
    probe values that split the current interval into n_attackers+1 parts;
    they lose ties to the target (the tie order is public). The order is a
    fresh uniform permutation per auction (beacon). Every comparison in which
    a corrupted seller meets the target narrows the interval.
    """
    n_honest = k - n_attackers
    need = []
    for _ in range(trials):
        honest = np.sort(rng.integers(0, B + 1, size=n_honest))[::-1]
        t_score = int(honest[target_rank - 1])
        others = np.delete(honest, target_rank - 1)
        lo, hi = 0, B
        auctions = 0
        while lo < hi and auctions < cap:
            auctions += 1
            width = hi - lo + 1
            probes = sorted({lo + max(1, (width * (a + 1)) // (n_attackers + 1))
                             for a in range(n_attackers)})
            probes = [min(p, hi) for p in probes]
            # sellers: 0 = target, 1..n_att = attackers, rest honest
            scores = [t_score] + probes + others.tolist()
            n_probe = len(probes)
            # tie order: lower index wins, so the target wins ties
            order = rng.permutation(len(scores))
            inc = order[0]
            for t in range(1, len(order)):
                c = order[t]
                sc, si = scores[c], scores[inc]
                c_wins = sc > si or (sc == si and c < inc)
                other = inc if c == 0 else (c if inc == 0 else -1)
                if 1 <= other <= n_probe:
                    p = scores[other]
                    # attacker beats target iff p > t_score
                    if p > t_score:
                        hi = min(hi, p - 1)
                    else:
                        lo = max(lo, p)
                if c_wins:
                    inc = c
        need.append(auctions if lo >= hi else np.inf)
    arr = np.array(need, dtype=float)
    # censored runs (> cap) count as +inf, so the quantiles stay unbiased
    return dict(median=float(np.median(arr)),
                p90=float(np.percentile(arr, 90)),
                censored=float(np.isinf(arr).mean()))


# --------------------------------------------------------------------------
# D. affine layer against an observing comparison backend
# --------------------------------------------------------------------------
def mask_distributions(A, E):
    a = np.full(A, 1.0 / A)                     # alpha uniform on {1..A}
    mu = np.convolve(a, a)                      # mu on {2..2A}
    mu_vals = np.arange(2, 2 * A + 1)
    eta = np.zeros(E * E + 1)                   # eta = beta_i * beta_j
    for bi in range(E + 1):
        for bj in range(E + 1):
            eta[bi * bj] += 1.0 / (E + 1) ** 2
    return mu_vals, mu, eta


def affine_leakage(B, A, E):
    """Shannon and min-entropy leakage of S from v = mu*S + eta.

    Prior: S uniform on {0..B}. Returns bits.
    """
    mu_vals, mu_p, eta_p = mask_distributions(A, E)
    baff = 2 * A * B + E * E
    pv = np.zeros(baff + 1)
    vmax = np.zeros(baff + 1)
    h_v_given_s = 0.0
    ps = 1.0 / (B + 1)
    ne = len(eta_p)
    for S in range(B + 1):
        cond = np.zeros(baff + 1)
        for m, pm in zip(mu_vals, mu_p):
            off = m * S
            cond[off:off + ne] += pm * eta_p
        nz = cond[cond > 0]
        h_v_given_s += ps * float(-(nz * np.log2(nz)).sum())
        joint = ps * cond
        pv += joint
        np.maximum(vmax, joint, out=vmax)
    nz = pv[pv > 0]
    h_v = float(-(nz * np.log2(nz)).sum())
    shannon = h_v - h_v_given_s
    min_leak = math.log2(vmax.sum() / ps)       # log2(V_post / V_prior)
    prior_bits = math.log2(B + 1)
    return dict(B=B, A=A, E=E, Baff=baff,
                w_bits=max(1, math.ceil(math.log2(baff + 1))),
                bsgs_ops=2 * (math.isqrt(baff) + 1),  # 2*ceil(sqrt(Baff+1)) baby+giant steps
                shannon_bits=shannon, min_entropy_bits=min_leak,
                prior_bits=prior_bits,
                residual_shannon=prior_bits - shannon)


def difference_leakage(B, A):
    """Leakage of D = S_i - S_j from dv = mu*D (both inputs observed)."""
    mu_vals, mu_p, _ = mask_distributions(A, 1)
    d_vals = np.arange(-B, B + 1)
    d_p = (B + 1 - np.abs(d_vals)) / (B + 1) ** 2
    joint = Counter()
    for d, pd in zip(d_vals, d_p):
        for m, pm in zip(mu_vals, mu_p):
            joint[(int(d), int(m * d))] += pd * pm
    pdv = Counter()
    for (d, dv), p in joint.items():
        pdv[dv] += p
    h_d = float(-(d_p * np.log2(d_p)).sum())
    h_dv = -sum(p * math.log2(p) for p in pdv.values())
    h_joint = -sum(p * math.log2(p) for p in joint.values())
    mi = h_d + h_dv - h_joint
    return dict(B=B, A=A, H_D=h_d, I_D_dv=mi)


def affine_moments(B, A, E):
    """Pearson correlation between S and v (relevant to timing channels)."""
    var_s = ((B + 1) ** 2 - 1) / 12.0
    mean_s = B / 2.0
    mu_vals, mu_p, eta_p = mask_distributions(A, E)
    e_mu = float((mu_vals * mu_p).sum())
    e_mu2 = float((mu_vals ** 2 * mu_p).sum())
    ev = np.arange(len(eta_p))
    var_eta = float((ev ** 2 * eta_p).sum() - (ev * eta_p).sum() ** 2)
    e_s2 = var_s + mean_s ** 2
    var_v = e_mu2 * e_s2 - (e_mu * mean_s) ** 2 + var_eta
    cov = e_mu * var_s
    return cov / math.sqrt(var_s * var_v)


# --------------------------------------------------------------------------
# E. allocation fidelity of integer score encoding (synthetic workload)
# --------------------------------------------------------------------------
def largest_remainder(W, Q):
    """Integer weights summing to Q for each row of W (largest remainder)."""
    raw = W * Q
    base = np.floor(raw).astype(np.int64)
    rem = Q - base.sum(axis=1)
    pos = np.argsort(np.argsort(-(raw - base), axis=1), axis=1)
    return base + (pos < rem[:, None])


def fidelity(rng, B_list, d, k, trials, rho=0.0):
    """Winner agreement, regret and tie rate of integer vs real scoring.

    Workload: d attributes in [0,1] (uniform, or Gaussian copula with
    correlation rho), weights ~ Dirichlet(1), k sellers. For each B the
    split Q (weight resolution) x M (attribute resolution), Q*M <= B, that
    maximises agreement is reported.
    """
    from scipy.special import ndtr
    rows = []
    cov = np.full((d, d), rho) + (1 - rho) * np.eye(d)
    chol = np.linalg.cholesky(cov)
    # shared workload across B values (common random numbers)
    W = rng.dirichlet(np.ones(d), size=trials)
    Z = rng.standard_normal((trials, k, d)) @ chol.T
    U = ndtr(Z)
    real = np.einsum("tkd,td->tk", U, W)
    real_win = real.argmax(axis=1)
    real_best = real.max(axis=1)
    for B in B_list:
        best = None
        q_cands = sorted({q for q in np.unique(np.round(np.geomspace(d, max(d, B // 2), 24)).astype(int))
                          if q >= d and B // q >= 1})
        for Q in q_cands:
            M = B // Q
            Wi = largest_remainder(W, Q)
            X = np.rint(U * M).astype(np.int64)
            S = np.einsum("tkd,td->tk", X, Wi)
            top = S.max(axis=1, keepdims=True)
            tied = (S == top).sum(axis=1)
            # deterministic tie rule: lowest seller index wins
            win = (S == top).argmax(axis=1)
            agree = float((win == real_win).mean())
            regret = (real_best - real[np.arange(trials), win]) / real_best
            cand = dict(B=B, Q=int(Q), M=int(M), agree=agree,
                        regret_mean=float(regret.mean()),
                        regret_p99=float(np.percentile(regret, 99)),
                        tie_rate=float((tied > 1).mean()))
            if best is None or cand["agree"] > best["agree"]:
                best = cand
        best["leak_bits_per_target"] = math.ceil(math.log2(B + 1))
        rows.append(best)
    return rows


# --------------------------------------------------------------------------
# F. latency model: linear vs bracket network component
# --------------------------------------------------------------------------
def network_model(ks, rtts_ms, E_vals):
    rows = []
    for k in ks:
        for rtt in rtts_ms:
            for E in E_vals:
                rows.append(dict(k=k, rtt_ms=rtt, E=E,
                                 linear_s=(k - 1) * E * rtt / 1000.0,
                                 bracket_s=math.ceil(math.log2(k)) * E * rtt / 1000.0))
    return rows


# --------------------------------------------------------------------------
# plotting (static figures for print; light surface only)
# --------------------------------------------------------------------------
INK = "#191919"
INK2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
S1, S2, S3 = "#257de0", "#f47230", "#00b894"


def _style():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 7.5,
        "axes.edgecolor": AXIS, "axes.linewidth": 0.6,
        "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
        "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.5,
        "grid.linestyle": "-", "axes.axisbelow": True,
        "legend.frameon": False, "legend.fontsize": 7,
        "lines.linewidth": 1.5, "lines.markersize": 4.5,
        "axes.spines.top": False, "axes.spines.right": False,
        "pdf.fonttype": 42, "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
    })
    return plt


def ranks_plotted(bs):
    return sorted({r["target_rank"] for r in bs})


def plot_all(res):
    plt = _style()
    os.makedirs(FIG, exist_ok=True)

    # A. single-auction leakage
    rows = res["single"]
    ks = [r["k"] for r in rows]
    fig, axs = plt.subplots(1, 2, figsize=(7.0, 2.3))
    ax = axs[0]
    ax.plot(ks, [r["H_ranking"] for r in rows], color=INK2, lw=1.0, marker="",
            label=r"full ranking, $\log_2 k!$")
    ax.plot(ks, [r["H_bracket"] for r in rows], color=S2, marker="s", label="bracket outcomes")
    ax.plot(ks, [r["H_linear"] for r in rows], color=S1, marker="o", label="linear outcomes")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel(r"candidate domains $k$"); ax.set_ylabel("bits disclosed to auctioneer")
    ax.set_xticks(ks); ax.set_xticklabels([str(k) for k in ks])
    ax.legend(loc="upper left")
    ax.set_title("(a) outcome entropy per auction", color=INK, fontsize=7.5, loc="left")
    ax = axs[1]
    ax.plot(ks, [100 * r["pairs_bracket"] for r in rows], color=S2, marker="s", label="bracket")
    ax.plot(ks, [100 * r["pairs_linear"] for r in rows], color=S1, marker="o", label="linear")
    ax.set_xscale("log"); ax.set_xticks(ks); ax.set_xticklabels([str(k) for k in ks])
    ax.set_xlabel(r"candidate domains $k$"); ax.set_ylabel("pairwise orders implied (%)")
    ax.set_ylim(0, None); ax.legend(loc="upper right")
    ax.set_title(r"(b) share of the $k(k-1)/2$ pairs revealed", color=INK, fontsize=7.5, loc="left")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_leak_single.pdf")); plt.close(fig)

    # B. repeated auctions
    rep = res["repeated"]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    m = np.arange(1, len(rep["curves"]["beacon"]) + 1)
    ax.plot(m, 100 * np.array(rep["curves"]["adaptive"]), color=S2,
            label="adaptive order (corrupted Adm)")
    ax.plot(m, 100 * np.array(rep["curves"]["beacon"]), color=S1,
            label="beacon order (control i)")
    ax.axvline(rep["lower_bound"], color=INK2, lw=0.8)
    ax.text(rep["lower_bound"] * 1.08, 3, "lower bound: %d auctions" % rep["lower_bound"],
            color=INK2, fontsize=6.5)
    ax.set_xscale("log")
    ax.set_xlabel(r"auctions with the same $k$ = %d sellers" % rep["k"])
    ax.set_ylabel("pairwise orders known (%)")
    ax.set_ylim(0, 101); ax.legend(loc="upper left", fontsize=6.5)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_leak_repeated.pdf")); plt.close(fig)

    # C. binary search
    bs = res["binsearch"]
    fig, ax = plt.subplots(figsize=(3.4, 2.3))
    for (B, c), color, mk in (((1000, 1), S1, "o"), ((1000, 3), S2, "s"), ((255, 1), S3, "^")):
        pts = [r for r in bs if r["B"] == B and r["attackers"] == c]
        ax.plot([r["target_rank"] for r in pts], [r["median"] for r in pts],
                color=color, marker=mk,
                label="$B_r$=%d, %d corrupted seller%s" % (B, c, "s" if c > 1 else ""))
    ax.axhline(math.ceil(math.log2(1000 + 1)), color=INK2, lw=0.8)
    ax.text(19, math.ceil(math.log2(1001)) * 0.72, "adversarial order ($B_r$=1000): 10",
            color=INK2, fontsize=6.5, ha="right")
    ax.set_yscale("log"); ax.set_ylim(5, None)
    ax.set_xticks(ranks_plotted(bs)); ax.minorticks_off()
    ax.set_yticks([10, 100, 1000]); ax.set_yticklabels(["10", "100", "1000"])
    ax.set_xlabel("rank of the targeted honest domain (1 = best)")
    ax.set_ylabel("auctions to recover its score\n(median)")
    ax.legend(loc="upper left", fontsize=6.5)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_binsearch.pdf")); plt.close(fig)

    # D. affine layer
    af = [r for r in res["affine"] if r["B"] == B_DEFAULT]
    As = [r["A"] for r in af]
    fig, axs = plt.subplots(1, 2, figsize=(7.0, 2.3))
    ax = axs[0]
    ax.plot(As, [r["prior_bits"] for r in af], color=INK2, lw=1.0, label=r"prior entropy of $S$")
    ax.plot(As, [r["min_entropy_bits"] for r in af], color=S2, marker="s", label="min-entropy leakage")
    ax.plot(As, [r["shannon_bits"] for r in af], color=S1, marker="o", label=r"Shannon leakage $I(S;v)$")
    ax.set_xscale("log", base=2); ax.set_xticks(As); ax.set_xticklabels([str(a) for a in As])
    ax.set_xlabel(r"mask bound $A_{\max}=E_{\max}$"); ax.set_ylabel(r"bits about $S$ from one input $v$")
    ax.set_ylim(0, None); ax.legend(loc="lower left")
    ax.set_title(r"(a) observing backend, $B_r$ = %d" % B_DEFAULT, color=INK, fontsize=7.5, loc="left")
    ax = axs[1]
    ax.plot(As, [r["w_bits"] for r in af], color=S1, marker="o")
    for r in af:
        if r["A"] in (2, 8, 64):
            ax.annotate("%d" % r["w_bits"], (r["A"], r["w_bits"]), textcoords="offset points",
                        xytext=(0, 5), ha="center", color=INK, fontsize=6.5)
    ax.set_xscale("log", base=2); ax.set_xticks(As); ax.set_xticklabels([str(a) for a in As])
    ax.set_xlabel(r"mask bound $A_{\max}=E_{\max}$"); ax.set_ylabel(r"minimum comparison width $w$ (bits)")
    ax.set_title(r"(b) minimum width $\lceil\log_2(B_{\mathrm{aff}}+1)\rceil$", color=INK, fontsize=7.5, loc="left")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_affine.pdf")); plt.close(fig)

    # E. fidelity
    fd = res["fidelity"]
    fig, axs = plt.subplots(1, 2, figsize=(7.0, 2.3))
    Bs = [r["B"] for r in fd["indep"]]
    ax = axs[0]
    ax.plot(Bs, [100 * (1 - r["agree"]) for r in fd["corr"]], color=S2, marker="s", label=r"correlated attributes ($\rho$=0.5)")
    ax.plot(Bs, [100 * (1 - r["agree"]) for r in fd["indep"]], color=S1, marker="o", label="independent attributes")
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel(r"score bound $B_r$"); ax.set_ylabel("winner differs from\nreal-valued policy (%)")
    ax.legend(loc="upper right")
    ax.set_title(r"(a) allocation fidelity, $k$ = %d, $d$ = %d" % (fd["k"], fd["d"]), color=INK, fontsize=7.5, loc="left")
    ax = axs[1]
    for key, color, mk, lab in (("corr", S2, "s", "correlated"), ("indep", S1, "o", "independent")):
        xs = [r["B"] for r in fd[key] if r["tie_rate"] > 0]
        ys = [100 * r["tie_rate"] for r in fd[key] if r["tie_rate"] > 0]
        ax.plot(xs, ys, color=color, marker=mk, label=lab)
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel(r"score bound $B_r$"); ax.set_ylabel("auctions decided by tie rule (%)")
    ax.legend(loc="upper right")
    ax.set_title("(b) tie rate of the top score", color=INK, fontsize=7.5, loc="left")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_fidelity.pdf")); plt.close(fig)


# --------------------------------------------------------------------------
# LaTeX outputs
# --------------------------------------------------------------------------
def ifmt(n):
    return "{:,}".format(int(n)).replace(",", "{,}")


def fmt(x, nd=1):
    return ("{:,.%df}" % nd).format(x).replace(",", "{,}")


def write_tex(res):
    os.makedirs(GEN, exist_ok=True)
    single = {r["k"]: r for r in res["single"]}
    s20 = single[K_DEFAULT]
    af_def = next(r for r in res["affine"] if r["B"] == B_DEFAULT and r["A"] == A_DEFAULT)
    dif_def = next(r for r in res["difference"] if r["B"] == B_DEFAULT and r["A"] == A_DEFAULT)
    rep = res["repeated"]

    def af(B, A):
        return next(r for r in res["affine"] if r["B"] == B and r["A"] == A)

    fid = {r["B"]: r for r in res["fidelity"]["indep"]}
    fidc = {r["B"]: r for r in res["fidelity"]["corr"]}
    bs = {(r["B"], r["attackers"], r["target_rank"]): r for r in res["binsearch"]}
    macros = {
        "anHoutLin": fmt(s20["H_linear"]),
        "anHoutBkt": fmt(s20["H_bracket"]),
        "anHrank": fmt(s20["H_ranking"]),
        "anResLin": fmt(s20["residual_linear"]),
        "anResBkt": fmt(s20["residual_bracket"]),
        "anChanges": fmt(s20["changes_linear"]),
        "anPairsLin": fmt(100 * s20["pairs_linear"]),
        "anPairsBkt": fmt(100 * s20["pairs_bracket"]),
        "anHoutLinHundred": fmt(single[100]["H_linear"]),
        "anHoutBktHundred": fmt(single[100]["H_bracket"]),
        "anRepLower": str(rep["lower_bound"]),
        "anRepBeaconOne": fmt(100 * rep["summary"]["beacon"]["frac_after_1"]),
        "anRepBeaconFive": fmt(100 * rep["summary"]["beacon"]["frac_after_5"]),
        "anRepBeaconTen": fmt(100 * rep["summary"]["beacon"]["frac_after_10"]),
        "anRepAdaptFive": fmt(100 * rep["summary"]["adaptive"]["frac_after_5"]),
        "anRepAdaptFull": fmt(rep["summary"]["adaptive"]["median_full"] or float("nan"), 0),
        "anRepBeaconTopQ": fmt(rep["summary"]["beacon"]["median_topq"] or float("nan"), 0),
        "anRepAdaptTopQ": fmt(rep["summary"]["adaptive"]["median_topq"] or float("nan"), 0),
        "anRepBeaconFull": (fmt(rep["summary"]["beacon"]["median_full"], 0)
                            if rep["summary"]["beacon"]["median_full"] else "$>$%d" % rep["m_max"]),
        "anRepBeaconNinety": str(rep["summary"]["beacon"]["m90"]),
        "anRepAdaptNinety": str(rep["summary"]["adaptive"]["m90"]),
        "anRepMmax": str(rep["m_max"]),
        "anRepBeaconFullFrac": fmt(100 * rep["summary"]["beacon"]["frac_full_within_max"], 0),
        "anBaff": ifmt(af_def["Baff"]),
        "anWbits": str(af_def["w_bits"]),
        "anAffShannon": fmt(af_def["shannon_bits"], 2),
        "anAffMin": fmt(af_def["min_entropy_bits"], 2),
        "anAffPrior": fmt(af_def["prior_bits"], 2),
        "anAffResidual": fmt(af_def["residual_shannon"], 2),
        "anDiffMI": fmt(dif_def["I_D_dv"], 2),
        "anDiffHD": fmt(dif_def["H_D"], 2),
        "anCorrSV": fmt(res["corr_sv"], 3),
        "anBsTopOne": fmt(bs[(1000, 1, 1)]["median"], 0),
        "anBsTopThree": fmt(bs[(1000, 3, 1)]["median"], 0),
        "anBsMidOne": fmt(bs[(1000, 1, 10)]["median"], 0),
        "anBsLowOne": fmt(bs[(1000, 1, max(r["target_rank"] for r in res["binsearch"]))]["median"], 0),
        "anBsLowCens": fmt(100 * bs[(1000, 1, max(r["target_rank"] for r in res["binsearch"]))]["censored"], 0),
        "anBsCap": str(res["binsearch_cap"]),
        "anFidDefault": fmt(100 * (1 - fid[1000]["agree"]), 2),
        "anFidDefaultCorr": fmt(100 * (1 - fidc[1000]["agree"]), 2),
        "anFidSmall": fmt(100 * (1 - fid[63]["agree"]), 1),
        "anTieDefault": fmt(100 * fid[1000]["tie_rate"], 2),
        "anTieSmall": fmt(100 * fid[63]["tie_rate"], 1),
        "anRegretDefault": fmt(100 * fid[1000]["regret_mean"], 3),
        "anRoundsBest": fmt(res["rounds_by_rank"][0]),
        "anRoundsWorst": fmt(res["rounds_by_rank"][-1]),
        "anRoundsMedianRank": fmt(res["rounds_by_rank"][K_DEFAULT // 2 - 1]),
        "anBsgsOps": str(af_def["bsgs_ops"]),
        "anAffShannonFast": fmt(af(255, 8)["shannon_bits"], 2),
        "anAffShannonPrivate": fmt(af(255, 32)["shannon_bits"], 2),
        "anAffShannonThirtyTwo": fmt(af(1000, 32)["shannon_bits"], 2),
        "anWbitsThirtyTwo": str(af(1000, 32)["w_bits"]),
        "anBsgsThirtyTwo": str(af(1000, 32)["bsgs_ops"]),
        "anFidFast": fmt(100 * (1 - fid[255]["agree"]), 2),
        "anFidQ": str(fid[1000]["Q"]),
        "anFidM": str(fid[1000]["M"]),
    }
    with open(os.path.join(GEN, "analytic_values.tex"), "w") as f:
        f.write("% Generated by analysis/opera_analytic.py -- do not edit by hand.\n")
        for k, v in macros.items():
            f.write("\\newcommand{\\%s}{%s}\n" % (k, v))

    with open(os.path.join(GEN, "tab_tournament_leakage.tex"), "w") as f:
        f.write("% Generated by analysis/opera_analytic.py\n")
        for k in (4, 10, 20, 50, 100):
            r = single[k]
            f.write("%d & %s & %s & %s & %s & %s & %d & %d \\\\\n" % (
                k, fmt(r["H_ranking"]), fmt(r["H_linear"]), fmt(r["H_bracket"]),
                fmt(100 * r["pairs_linear"]), fmt(100 * r["pairs_bracket"]),
                r["depth_linear"], r["depth_bracket"]))

    with open(os.path.join(GEN, "tab_affine.tex"), "w") as f:
        f.write("% Generated by analysis/opera_analytic.py\n")
        for r in res["affine"]:
            if r["B"] != B_DEFAULT:
                continue
            d = next(x for x in res["difference"] if x["B"] == r["B"] and x["A"] == r["A"])
            f.write("%d & %s & %d & %d & %s & %s & %s \\\\\n" % (
                r["A"], ifmt(r["Baff"]),
                r["w_bits"], r["bsgs_ops"], fmt(r["shannon_bits"], 2),
                fmt(r["min_entropy_bits"], 2), fmt(d["I_D_dv"], 2)))

    with open(os.path.join(GEN, "tab_fidelity.tex"), "w") as f:
        f.write("% Generated by analysis/opera_analytic.py\n")
        for r, rc in zip(res["fidelity"]["indep"], res["fidelity"]["corr"]):
            f.write("%s & %d$\\times$%d & %s & %s & %s & %s & %d \\\\\n" % (
                ifmt(r["B"]),
                r["Q"], r["M"], fmt(100 * (1 - r["agree"]), 2), fmt(100 * (1 - rc["agree"]), 2),
                fmt(100 * r["regret_mean"], 3), fmt(100 * r["tie_rate"], 2),
                r["leak_bits_per_target"]))

    with open(os.path.join(GEN, "tab_network_model.tex"), "w") as f:
        f.write("% Generated by analysis/opera_analytic.py\n")
        for k in (10, 20, 50):
            for shape, key in (("LIN", "linear_s"), ("BKT", "bracket_s")):
                cells = []
                for rtt in (1, 50, 100, 200):
                    lo = next(r for r in res["network"] if r["k"] == k and r["rtt_ms"] == rtt and r["E"] == 1.5)
                    hi = next(r for r in res["network"] if r["k"] == k and r["rtt_ms"] == rtt and r["E"] == 3.5)
                    cells.append("%s--%s" % (fmt(lo[key], 2), fmt(hi[key], 2)))
                f.write("%s & %s & %s \\\\\n" % (str(k) if shape == "LIN" else "", shape, " & ".join(cells)))



# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="fewer Monte Carlo trials")
    ap.add_argument("--seed", type=int, default=20261215)
    args = ap.parse_args()
    rng = np.random.default_rng(args.seed)
    q = args.quick

    res = {"seed": args.seed}
    res["enumeration_check"] = verify_entropy_by_enumeration()
    res["rounds_by_rank"] = rounds_by_rank(rng, K_DEFAULT, 4000 if q else 40000)
    res["single"] = single_auction_leakage(rng, [4, 8, 10, 16, 20, 32, 50, 64, 100],
                                           trials=200 if q else 2000)
    m_max = 400
    curves, summary, lower = repeated_auctions(rng, K_DEFAULT, m_max, trials=20 if q else 200)
    res["repeated"] = dict(k=K_DEFAULT, m_max=m_max, lower_bound=lower, summary=summary,
                           curves={k: v.tolist() for k, v in curves.items()})
    cap = 5000
    res["binsearch_cap"] = cap
    bs = []
    ranks = [1, 2, 3, 5, 10, 15, 19]
    for B, c in ((1000, 1), (1000, 3), (255, 1)):
        for tr in ranks:
            if tr > K_DEFAULT - c:
                continue
            r = bisection_attack(rng, K_DEFAULT, B, tr, c, trials=20 if q else 150, cap=cap)
            r.update(B=B, attackers=c, target_rank=tr)
            bs.append(r)
    res["binsearch"] = bs
    res["affine"] = [affine_leakage(B, A, A) for B in (255, B_DEFAULT)
                     for A in (1, 2, 4, 8, 16, 32, 64)]
    res["difference"] = [difference_leakage(B, A) for B in (255, B_DEFAULT)
                         for A in (1, 2, 4, 8, 16, 32, 64)]
    res["corr_sv"] = affine_moments(B_DEFAULT, A_DEFAULT, E_DEFAULT)
    B_list = [15, 63, 255, 1000, 4095, 65535]
    nt = 400 if q else 4000
    res["fidelity"] = dict(k=K_DEFAULT, d=6, trials=nt,
                           indep=fidelity(rng, B_list, 6, K_DEFAULT, nt, rho=0.0),
                           corr=fidelity(rng, B_list, 6, K_DEFAULT, nt, rho=0.5))
    res["network"] = network_model([4, 10, 20, 50, 100], [1, 50, 100, 200], [1.5, 3.5])

    os.makedirs(GEN, exist_ok=True)
    with open(os.path.join(GEN, "analytic_results.json"), "w") as f:
        json.dump(res, f, indent=1)
    write_tex(res)
    plot_all(res)

    s20 = next(r for r in res["single"] if r["k"] == 20)
    print("rounds by rank:", [round(x, 2) for x in res["rounds_by_rank"]])
    print("k=20 linear H_out=%.2f bits, changes=%.2f, log2(20!)=%.2f, bracket=%.2f"
          % (s20["H_linear"], s20["changes_linear"], s20["H_ranking"], s20["H_bracket"]))
    print("pairs revealed: linear %.1f%%, bracket %.1f%%"
          % (100 * s20["pairs_linear"], 100 * s20["pairs_bracket"]))
    print("repeated:", json.dumps(summary))
    for r in bs:
        print("binsearch", r)
    for r in res["affine"]:
        print("affine", {k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
    for r in res["difference"]:
        print("diff", {k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})
    print("corr(S,v) =", res["corr_sv"])
    for r in res["fidelity"]["indep"]:
        print("fid-indep", r)
    for r in res["fidelity"]["corr"]:
        print("fid-corr", r)


if __name__ == "__main__":
    main()
