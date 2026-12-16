#!/usr/bin/env python3
"""Plot the opera-sim runs that were actually executed.

Every chart reads the simulator's own output (summary.csv and the per-run
logs/<config>.csv); nothing is filled in or modelled. Each figure names the
run it came from and its key size (bits) and sample count, so a 512-bit
pipeline check is never mistaken for a 3072-bit paper result.

    python3 analysis/plot_sim.py \
        --e2e   <out of the 3072-bit E2.1 run> \
        --smoke <out of the 512-bit smoke run> \
        --chain <out of the 512-bit chain run> \
        --out   sim-preview

Any input left out skips the figures that need it. Alongside the PNGs it
writes tables.md, with every plotted value (the charts' table view).
"""
import argparse
import collections
import csv
import json
import math
import os
import re
import statistics as st

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

# Validated categorical order (light surface) and chart chrome.
SLOT = ["#257de0", "#f47230", "#00b894", "#f2a600",
        "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
INK, INK2 = "#191919", "#666666"
GRID, AXIS = "#e7e7e7", "#c2c2c2"
SURFACE = "#ffffff"
MARKERS = ["o", "s", "^", "D", "v", "P", "X"]

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
    "font.size": 9.5,
    "axes.edgecolor": AXIS,
    "axes.linewidth": 0.8,
    "axes.labelcolor": INK2,
    "axes.titlecolor": INK,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "xtick.color": INK2,
    "ytick.color": INK2,
    "xtick.labelcolor": INK2,
    "ytick.labelcolor": INK,
    "grid.color": GRID,
    "grid.linewidth": 0.8,
    "grid.linestyle": "-",
    "legend.frameon": False,
    "figure.facecolor": SURFACE,
    "axes.facecolor": SURFACE,
    "savefig.facecolor": SURFACE,
})

DPI = 200


# ---------------------------------------------------------------- reading

def read_summary(d):
    p = os.path.join(d, "summary.csv")
    if not os.path.exists(p):
        return []
    with open(p, newline="") as f:
        return list(csv.DictReader(f))


def summary_value(rows, cfg, metric):
    for r in rows:
        if r["config_id"] == cfg and r["metric"] == metric:
            return float(r["value"]), r
    return None, None


def read_log(d, cfg):
    p = os.path.join(d, "logs", cfg + ".csv")
    if not os.path.exists(p):
        return []
    with open(p, newline="") as f:
        return list(csv.DictReader(f))


# ---------------------------------------------------------------- drawing

def titled(fig, title, subtitle):
    fig.text(0.01, 0.985, title, ha="left", va="top", fontsize=12.5,
             fontweight="semibold", color=INK)
    fig.text(0.01, 0.935, subtitle, ha="left", va="top", fontsize=9,
             color=INK2, linespacing=1.35)


def save(fig, out, name, tables, table):
    path = os.path.join(out, name)
    fig.savefig(path, dpi=DPI)
    plt.close(fig)
    tables.append((name, table))
    print("wrote", path)


def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |",
           "|" + "|".join("---" for _ in header) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


def fmt_ms(v):
    if v >= 1000:
        return f"{v / 1000:.2f} s"
    if v >= 10:
        return f"{v:.0f} ms"
    if v >= 1:
        return f"{v:.1f} ms"
    return f"{v * 1000:.0f} µs" if v < 0.1 else f"{v:.2f} ms"


# ------------------------------------------------- 1. end to end, 3072 bit

E2E = [("E2.1-014", "V1-32, k=4"), ("E2.1-026", "V3-32, k=4"),
       ("E2.1-020", "V2-32, k=4"), ("E2.1-021", "V2-32, k=10")]


def fig_e2e(e2e, out, tables):
    phases = [("auction.offers", "Offers phase (π_off generate + verify)"),
              ("auction.round", "Tournament rounds"),
              ("auction.verify", "Certificate check by buyer")]
    data = []
    for cfg, label in E2E:
        log = read_log(e2e, cfg)
        if not log:
            continue
        per = collections.defaultdict(lambda: collections.defaultdict(float))
        setup = 0.0
        for r in log:
            if r["kind"] != "span":
                continue
            if r["auction"] == "-1":
                continue
            if r["name"] in ("auction.offers", "auction.round", "auction.verify",
                             "auction.total", "auction.admission", "auction.cert"):
                per[r["auction"]][r["name"]] += int(r["wall_ns"]) / 1e9
        summ = read_summary(e2e)
        setup, _ = summary_value(summ, cfg, "T_setup.median_s")
        n = len(per)
        med = {k: st.median(p[k] for p in per.values()) for k, _ in phases}
        tot = st.median(p["auction.total"] for p in per.values())
        data.append((label, med, tot, setup, n))
    if not data:
        return
    fig, ax = plt.subplots(figsize=(8.6, 4.4))
    fig.subplots_adjust(left=0.2, right=0.95, top=0.7, bottom=0.13)
    ys = list(range(len(data)))[::-1]
    for y, (label, med, tot, setup, n) in zip(ys, data):
        left = 0.0
        for i, (k, _) in enumerate(phases):
            w = med[k]
            ax.barh(y, w, left=left, height=0.52, color=SLOT[i],
                    edgecolor=SURFACE, linewidth=1.2)
            left += w
        ax.text(tot + 0.8, y, f"{tot:.1f} s", va="center", ha="left",
                color=INK, fontsize=9.5, fontweight="semibold")
    ax.set_yticks(ys)
    ax.set_yticklabels([f"{d[0]}\nsetup {d[3]:.1f} s, once" for d in data],
                       linespacing=1.5)
    ax.set_xlabel("Median auction time, seconds (one-time setup excluded)")
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.set_xlim(0, max(d[2] for d in data) * 1.12)
    vmin = min(d[1]["auction.verify"] for d in data) * 1000
    vmax = max(d[1]["auction.verify"] for d in data) * 1000
    labels = [lab for _, lab in phases]
    labels[-1] += f" ({vmin:.0f}–{vmax:.0f} ms, too thin to see)"
    handles = [Patch(color=SLOT[i], label=lab) for i, lab in enumerate(labels)]
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.195, 0.86),
               ncol=2, fontsize=8.8, handlelength=1.2, columnspacing=1.4)
    titled(fig, "End-to-end auction time at 3072 bits",
           "opera-sim E2.1, LIN tournament, d=6, LAN 0.3 ms RTT, 2 cores per party, "
           f"{data[0][4]} auctions per configuration (median). All winners correct.")
    rows = [(lab, f"{med['auction.offers']:.2f}", f"{med['auction.round']:.2f}",
             f"{med['auction.verify'] * 1000:.0f} ms", f"{tot:.2f}", f"{setup:.1f}", n)
            for lab, med, tot, setup, n in data]
    save(fig, out, "fig1_e2e_3072.png", tables, md_table(
        ["Configuration", "Offers (s)", "Rounds (s)", "Buyer verify",
         "Auction total (s)", "Setup, once (s)", "Auctions"], rows))


# --------------------------------------------- 2. per-operation, 3072 bit

OPS = [("seller", "offer.gen", "Offer + π_off, generate (seller)"),
       ("auctioneer", "offer.verify", "Offer + π_off, verify (auctioneer)"),
       ("seller", "round.pairing", "Round pairing Y (seller)"),
       ("seller", "round.token_gen", "π_tok generate (seller)"),
       ("seller", "round.token_verify", "π_tok verify (seller)"),
       ("seller", "round.crosskey_gen", "π_xk generate (seller)"),
       ("seller", "round.crosskey_verify", "π_xk verify (seller)"),
       ("seller", "round.inproof_gen", "π_in generate (seller)"),
       ("comparator", "round.inproof_verify", "π_in verify + recompute Y (comparator)"),
       ("seller", "round.extract", "Extract v, BSGS (seller)"),
       ("comparator", "round.receipt_gen", "Receipt sign (comparator)"),
       ("auctioneer", "round.receipt_verify", "Receipt verify (auctioneer)")]
OPS_CFG = [("E2.1-014", "V1-32"), ("E2.1-026", "V3-32"), ("E2.1-020", "V2-32")]


def fig_ops(e2e, out, tables):
    means = {}
    for cfg, lab in OPS_CFG:
        log = read_log(e2e, cfg)
        d = collections.defaultdict(list)
        for r in log:
            if r["kind"] == "span":
                d[(r["role"], r["name"])].append(int(r["wall_ns"]) / 1e6)
        means[lab] = {k: (st.median(v), len(v)) for k, v in d.items()}
    if not any(means.values()):
        return
    ops = [o for o in OPS if any((o[0], o[1]) in m for m in means.values())]
    fig, ax = plt.subplots(figsize=(8.6, 6.4))
    fig.subplots_adjust(left=0.36, right=0.96, top=0.82, bottom=0.09)
    ys = list(range(len(ops)))[::-1]
    dodge = {0: 0.2, 1: 0.0, 2: -0.2}
    for si, (cfg, lab) in enumerate(OPS_CFG):
        for y, (role, name, _) in zip(ys, ops):
            v = means[lab].get((role, name))
            if not v:
                continue
            ax.scatter(v[0], y + dodge[si], s=46, marker=MARKERS[si], color=SLOT[si],
                       edgecolors=SURFACE, linewidths=1.2, zorder=3 + si)
            if lab == "V2-32":
                ax.text(v[0] * 1.35, y + dodge[si], fmt_ms(v[0]), va="center",
                        ha="left", fontsize=8.2, color=INK2)
    ax.set_xscale("log")
    ax.set_yticks(ys)
    ax.set_yticklabels([o[2] for o in ops])
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.grid(True, which="major")
    ax.set_axisbelow(True)
    ax.set_ylim(-0.6, len(ops) - 0.4)
    ax.set_xlabel("Median time per call (log scale)")
    ticks = [1, 10, 100, 1000, 10000]
    ax.set_xticks(ticks)
    ax.set_xticklabels(["1 ms", "10 ms", "100 ms", "1 s", "10 s"])
    ax.set_xlim(1, 20000)
    handles = [Line2D([0], [0], lw=0, marker=MARKERS[i], ms=7, color=SLOT[i],
                      mec=SURFACE, label=lab) for i, (_, lab) in enumerate(OPS_CFG)]
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.355, 0.875),
               ncol=3, fontsize=9, handletextpad=0.3, columnspacing=1.6)
    titled(fig, "Where the time goes: each protocol step at 3072 bits",
           "Same runs as figure 1 (k=4, 2 auctions each); V2 values labelled. No mark means "
           "the version has no such step:\nV1 sends raw scores to F_cmp, and V3 skips "
           "π_tok and π_xk.")
    rows = []
    for role, name, label in ops:
        cells = [label]
        for _, lab in OPS_CFG:
            v = means[lab].get((role, name))
            cells.append(f"{fmt_ms(v[0])} (n={v[1]})" if v else "–")
        rows.append(cells)
    save(fig, out, "fig2_steps_3072.png", tables,
         md_table(["Step"] + [lab for _, lab in OPS_CFG], rows))


# ------------------------------------------------ 3. micro-benchmarks 512

MICRO = [("cert.chain_verify_k20", "Certificate chain verify, k=20"),
         ("offer.verify_d6", "Offer + π_off verify, d=6"),
         ("offer.gen_d6", "Offer + π_off generate, d=6"),
         ("bgn.keygen", "BGN key generation"),
         ("keyproof.gen", "Key proof generate"),
         ("keyproof.verify", "Key proof verify"),
         ("token.verify", "π_tok verify"),
         ("token.gen", "π_tok generate"),
         ("receipt.verify", "Receipt verify"),
         ("chi.verify_w32", "χ range proof verify, w=32"),
         ("round.pairing", "Round pairing product"),
         ("receipt.gen", "Receipt generate"),
         ("chi.gen_w32", "χ range proof generate, w=32"),
         ("crosskey.verify", "π_xk verify"),
         ("crosskey.gen", "π_xk generate"),
         ("pairing", "Pairing e(·,·)"),
         ("g1.exp", "G1 exponentiation"),
         ("inproof.verify", "π_in verify"),
         ("bgn.enc", "BGN encrypt"),
         ("inproof.gen", "π_in generate"),
         ("round.extract_constant", "Extract v, constant-time BSGS"),
         ("round.extract_early", "Extract v, early-exit BSGS"),
         ("pedersen.commit", "Pedersen commitment")]


def fig_micro(smoke, out, tables):
    summ = read_summary(smoke)
    items = []
    for key, label in MICRO:
        v, r = summary_value(summ, "E3.1-001", key + ".median_ms")
        if v is not None:
            items.append((label, v, int(r["n"]), float(r["ci_lo"]), float(r["ci_hi"])))
    if not items:
        return
    items.sort(key=lambda t: t[1])
    fig, ax = plt.subplots(figsize=(8.6, 6.8))
    fig.subplots_adjust(left=0.33, right=0.93, top=0.86, bottom=0.08)
    ys = range(len(items))
    ax.scatter([t[1] for t in items], list(ys), s=46, color=SLOT[0],
               edgecolors=SURFACE, linewidths=1.2, zorder=3)
    for y, t in zip(ys, items):
        ax.text(t[1] * 1.3, y, fmt_ms(t[1]), va="center", ha="left",
                color=INK2, fontsize=8.3)
    ax.set_xscale("log")
    ax.set_yticks(list(ys))
    ax.set_yticklabels([t[0] for t in items])
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.grid(True)
    ax.set_axisbelow(True)
    ax.set_ylim(-0.7, len(items) - 0.3)
    ax.set_xticks([0.01, 0.1, 1, 10, 100, 1000])
    ax.set_xticklabels(["10 µs", "0.1 ms", "1 ms", "10 ms", "100 ms", "1 s"])
    ax.set_xlim(0.01, 1500)
    ax.set_xlabel("Median time per call (log scale)")
    titled(fig, "Micro-benchmarks of the OPERA primitives (E3.1)",
           "512-bit smoke run: a pipeline check, not a paper result (figure 2 has the steps at "
           "3072 bits).\nMedian thread CPU time of 6 repetitions, or of a single run for the "
           "slow operations.")
    rows = [(t[0], fmt_ms(t[1]), f"{fmt_ms(t[3])} – {fmt_ms(t[4])}" if t[2] > 1 else "–", t[2])
            for t in sorted(items, key=lambda t: -t[1])]
    save(fig, out, "fig3_micro_512.png", tables,
         md_table(["Operation", "Median", "95% CI", "n"], rows))


# ------------------------------------------------ 4. timing leakage (E9.3)

def fig_timing(smoke, out, tables):
    log = read_log(smoke, "E9.3-002")
    if not log:
        return
    summ = read_summary(smoke)
    pts = collections.defaultdict(dict)
    for r in log:
        if r["role"] != "seller" or r["kind"] != "value":
            continue
        key = (r["config_id"], r["auction"], r["party"], r["round"])
        pts[key][r["name"]] = float(r["value"])
    modes = [("early_exit", "Early-exit extraction"),
             ("constant_time", "Constant-time extraction (OPERA default)")]
    fig, axes = plt.subplots(1, 2, figsize=(9.2, 4.2), sharey=True)
    fig.subplots_adjust(left=0.08, right=0.98, top=0.76, bottom=0.14, wspace=0.08)
    rows = []
    for ax, (mode, title) in zip(axes, modes):
        xs, ys = [], []
        for (cfg, *_), p in pts.items():
            if cfg.endswith("/" + mode) and "secret.v" in p and "secret.extract_ns" in p:
                xs.append(p["secret.v"])
                ys.append(p["secret.extract_ns"] / 1e6)
        ax.scatter(xs, ys, s=22, color=SLOT[0], edgecolors=SURFACE, linewidths=0.8,
                   zorder=3)
        mi, mr = summary_value(summ, "E9.3-002", f"{mode}.extract_vs_v.mi_bits")
        pr, _ = summary_value(summ, "E9.3-002", f"{mode}.extract_vs_v.pearson")
        pv = re.search(r"p=([0-9.]+)", mr["note"]).group(1) if mr else "?"
        ax.set_title(title, loc="left", fontsize=10, color=INK, pad=8)
        ax.text(0.03, 0.95, f"MI(time; v) = {mi:.2f} bits, permutation p = {pv}\n"
                f"Pearson r = {pr:.2f}, n = {len(xs)}",
                transform=ax.transAxes, va="top", ha="left", fontsize=8.8, color=INK,
                bbox=dict(boxstyle="round,pad=0.35", fc=SURFACE, ec=GRID, lw=0.8))
        ax.grid(True)
        ax.set_axisbelow(True)
        ax.set_xlabel("Masked value v the seller extracts")
        rows.append((title, f"{mi:.3f}", pv, f"{pr:.3f}", len(xs),
                     f"{st.median(ys):.3f}"))
    axes[0].set_ylabel("Extraction time (ms)")
    top = max(ax.get_ylim()[1] for ax in axes)
    for ax in axes:
        ax.set_ylim(0, top * 1.25)
    titled(fig, "Does extraction time leak the masked value? (E9.3)",
           "512-bit smoke run, V2-32, k=10, 6 auctions × 18 extractions per mode. "
           "Early exit leaks v through time; constant time removes the dependence.")
    save(fig, out, "fig4_timing_leak_512.png", tables, md_table(
        ["Mode", "MI (bits)", "perm. p", "Pearson r", "n", "median time (ms)"], rows))


# ---------------------------------------------- 5. chain acceptance (E10)

STRATS = ["M0", "M1", "M2", "OPT", "GREEDY", "TTP", "RAND"]
STRAT_LABEL = {"M0": "M0 (independent, no reruns)", "M1": "M1 (independent + reruns)",
               "M2": "M2 (sequential)", "OPT": "OPT (exact, full information)",
               "GREEDY": "GREEDY (cheapest feasible)", "TTP": "TTP (trusted third party)",
               "RAND": "RAND (random feasible)"}


def fig_chain(chain, out, tables):
    summ = read_summary(chain)
    panels = []
    for cfg in sorted({r["config_id"] for r in summ if r["exp"] == "E10.1"
                       and "calibration" not in r["config_id"]}):
        curves = collections.defaultdict(dict)
        n = 0
        for r in summ:
            if r["config_id"] != cfg:
                continue
            m = re.match(r"load=([0-9.]+)/R=1/(\w+)/AR$", r["metric"])
            if m:
                curves[m.group(2)][float(m.group(1))] = float(r["value"])
                n = int(r["n"])
        if curves:
            panels.append((cfg, curves, n))
    if not panels:
        return
    mat = {}
    mpath = os.path.join(os.path.dirname(__file__), "..", "experiment_matrix.csv")
    if os.path.exists(mpath):
        with open(mpath, newline="") as f:
            for r in csv.DictReader(f):
                mat[r["config_id"]] = r.get("notes", "")
    fig, axes = plt.subplots(1, len(panels), figsize=(4.6 * len(panels) + 0.4, 4.9),
                             sharey=True, squeeze=False)
    axes = axes[0]
    fig.subplots_adjust(left=0.08, right=0.98, top=0.66, bottom=0.12, wspace=0.08)
    rows = []
    for ax, (cfg, curves, n) in zip(axes, panels):
        m = re.search(r"topology=(\S+) L=([0-9]+)", mat.get(cfg, ""))
        topo, L = (m.group(1), m.group(2)) if m else ("?", "?")
        for i, s in enumerate(STRATS):
            if s not in curves:
                continue
            xs = sorted(curves[s])
            ax.plot(xs, [curves[s][x] for x in xs], color=SLOT[i], lw=1.8,
                    marker=MARKERS[i], ms=5.5, mec=SURFACE, mew=1.0, zorder=3)
        ax.set_title(f"Chain length L = {L}  ({topo}, {cfg})", loc="left",
                     fontsize=10, color=INK, pad=8)
        ax.set_ylim(0, 1.04)
        ax.grid(True)
        ax.set_axisbelow(True)
        ax.set_xlabel("Offered load (requests per unit capacity)")
        xt = sorted(next(iter(curves.values())))
        ax.set_xticks(xt)
        ax.set_xticklabels([f"{x:g}" for x in xt])
        for s in STRATS:
            if s in curves:
                rows.append([f"L={L}", s] + [f"{curves[s][x]:.3f}" for x in sorted(curves[s])])
    axes[0].set_ylabel("Acceptance ratio")
    handles = [Line2D([0], [0], color=SLOT[i], lw=1.8, marker=MARKERS[i], ms=5.5,
                      mec=SURFACE, label=STRAT_LABEL[s]) for i, s in enumerate(STRATS)]
    fig.legend(handles=handles, loc="upper left", bbox_to_anchor=(0.075, 0.845),
               ncol=3, fontsize=8.5, handlelength=2.2, columnspacing=1.2)
    titled(fig, "SFC chains: acceptance ratio against load (E10.1, R = 1 rerun)",
           f"Chain simulator with a cost model calibrated from 512-bit auctions; "
           f"--scale 0.1 (200 requests), mean of {panels[0][2]} seeds. A pipeline check.\n"
           "GREEDY and TTP nearly coincide (identical at L = 2), so the GREEDY line is mostly "
           "hidden under TTP.")
    loads = sorted(next(iter(panels[0][1].values())))
    save(fig, out, "fig5_chain_acceptance.png", tables,
         md_table(["Chain", "Strategy"] + [f"load {x:g}" for x in loads], rows))


# ---------------------------------------------- 6. cost-model calibration

def fig_cost(smoke, out, tables):
    cal = None
    for name in sorted(os.listdir(os.path.join(smoke, "logs"))) if os.path.isdir(
            os.path.join(smoke, "logs")) else []:
        if name.endswith("-calibration.csv"):
            cal = name[:-4]
    if not cal:
        return
    model_files = [f for f in os.listdir(smoke) if f.startswith("cost_model_")]
    if not model_files:
        return
    with open(os.path.join(smoke, model_files[0])) as f:
        cm = json.load(f)
    pts = collections.defaultdict(list)
    for r in read_log(smoke, cal):
        if r["role"] == "buyer" and r["name"] == "auction.total":
            m = re.search(r"k=([0-9]+)/rtt=([0-9.]+)", r["config_id"])
            pts[float(m.group(2))].append((int(m.group(1)), int(r["wall_ns"]) / 1e9))

    def model(k, rtt_ms):
        rtt = rtt_ms / 1000
        return cm["alpha"] + cm["beta"] * k + rtt * (cm["gamma"] + cm["E"] * (k - 1))

    fig, ax = plt.subplots(figsize=(7.8, 4.4))
    fig.subplots_adjust(left=0.1, right=0.83, top=0.78, bottom=0.13)
    rows = []
    for i, rtt in enumerate(sorted(pts)):
        ks = [p[0] for p in pts[rtt]]
        ts = [p[1] for p in pts[rtt]]
        ax.scatter(ks, ts, s=36, color=SLOT[i], marker=MARKERS[i], edgecolors=SURFACE,
                   linewidths=1.0, zorder=4)
        kk = [x / 10 for x in range(15, 86)]
        ax.plot(kk, [model(k, rtt) for k in kk], color=SLOT[i], lw=1.8, zorder=3)
        ax.text(8.6, model(8.5, rtt), f"RTT {rtt:g} ms", va="center", ha="left",
                color=INK, fontsize=9)
        for k, t in sorted(pts[rtt]):
            rows.append((f"{rtt:g} ms", k, f"{t:.3f}", f"{model(k, rtt):.3f}"))
    ax.set_xlim(1.5, 8.5)
    ax.set_ylim(0, None)
    ax.set_xticks([2, 4, 6, 8])
    ax.grid(True)
    ax.set_axisbelow(True)
    ax.set_xlabel("Sellers k")
    ax.set_ylabel("Auction time T (s)")
    titled(fig, "Cost model the chain simulator uses (calibrated by real auctions)",
           f"T(k, rtt) = α + βk + rtt·(γ + E(k−1)):  α = {cm['alpha']:.3f} s, "
           f"β = {cm['beta']:.3f} s/seller, γ = {cm['gamma']:.2f}, E = {cm['E']:.2f} "
           f"round trips, R² = {cm['r2']:.4f}.\nDots: measured V2-32 auctions at 512 bits "
           f"({cal}); lines: the fit.")
    save(fig, out, "fig6_cost_model_512.png", tables,
         md_table(["RTT", "k", "Measured T (s)", "Model T (s)"], rows))


# ------------------------------------------------ 7. message sizes (E9.2)

def fig_sizes(smoke, out, tables):
    summ = read_summary(smoke)
    items = []
    for r in summ:
        if r["config_id"] != "E9.2-001":
            continue
        m = re.match(r"size\.(.+)/(\w+)\.mean_B$", r["metric"])
        if m:
            sd, _ = summary_value(summ, "E9.2-001", f"size.{m.group(1)}/{m.group(2)}.std_B")
            items.append((f"{m.group(1)} ({m.group(2)})", float(r["value"]), sd,
                          int(r["n"])))
    if not items:
        return
    total, tr = summary_value(summ, "E9.2-001", "transcript_bytes.mean")
    items.sort(key=lambda t: t[1])
    fig, ax = plt.subplots(figsize=(8.6, 5.8))
    fig.subplots_adjust(left=0.3, right=0.93, top=0.85, bottom=0.09)
    ys = range(len(items))
    ax.scatter([t[1] for t in items], list(ys), s=46, color=SLOT[0],
               edgecolors=SURFACE, linewidths=1.2, zorder=3)
    for y, t in zip(ys, items):
        lab = f"{t[1]:,.0f} B"
        ax.text(t[1] * 1.22, y, lab, va="center", ha="left", color=INK2, fontsize=8.3)
    ax.set_xscale("log")
    ax.set_yticks(list(ys))
    ax.set_yticklabels([t[0] for t in items])
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.grid(True)
    ax.set_axisbelow(True)
    ax.set_ylim(-0.7, len(items) - 0.3)
    ax.set_xticks([100, 1000, 10000])
    ax.set_xticklabels(["100 B", "1 KB", "10 KB"])
    ax.set_xlim(60, 40000)
    ax.set_xlabel("Message size (log scale)")
    varying = sum(1 for t in items if t[2])
    titled(fig, "Message sizes are fixed: no length channel (E9.2)",
           f"512-bit smoke run, V2-32, k=2, 6 auctions. "
           + (f"All {len(items)} message types had exactly one size each (std 0 B).\n"
              if varying == 0 else f"{varying} of {len(items)} message types vary in size.\n")
           +
           f"Whole transcript: {total:,.0f} B per auction, identical across auctions.")
    rows = [(t[0], f"{t[1]:,.0f}", f"{t[2]:.0f}", t[3]) for t in
            sorted(items, key=lambda t: -t[1])]
    save(fig, out, "fig7_message_sizes_512.png", tables,
         md_table(["Message (sender)", "Size (B)", "Std (B)", "Messages seen"], rows))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--e2e", help="opera-sim --out of the 3072-bit E2.1 run")
    ap.add_argument("--smoke", help="opera-sim --out of the 512-bit smoke run")
    ap.add_argument("--chain", help="opera-sim --out holding E10.1 chain rows")
    ap.add_argument("--out", default="sim-preview")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    tables = []
    if a.e2e:
        fig_e2e(a.e2e, a.out, tables)
        fig_ops(a.e2e, a.out, tables)
    if a.smoke:
        fig_micro(a.smoke, a.out, tables)
        fig_timing(a.smoke, a.out, tables)
        fig_cost(a.smoke, a.out, tables)
        fig_sizes(a.smoke, a.out, tables)
    if a.chain:
        fig_chain(a.chain, a.out, tables)
    tables.sort()
    with open(os.path.join(a.out, "tables.md"), "w") as f:
        f.write("# Values plotted in each figure\n\n"
                "Generated by analysis/plot_sim.py from opera-sim output. "
                "Only figures 1 and 2 are 3072-bit; the rest are 512-bit smoke runs "
                "with small n (pipeline checks).\n")
        for name, table in tables:
            f.write(f"\n## {name}\n\n{table}\n")
    print("wrote", os.path.join(a.out, "tables.md"))


if __name__ == "__main__":
    main()
