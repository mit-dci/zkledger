#!/usr/bin/env python3
"""Figures, tables and number macros for the paper's evaluation section.

Reads the outputs of the measurement campaign (campaign/make_campaign.py,
run with opera-sim) and writes, into --out:

  fig_*.pdf             the figures of the evaluation section
  tab_*.tex             table bodies (\\input inside a tabular)
  measured_values.tex   one \\newcommand per number quoted in the text

Every value comes from a summary.csv or a per-run log of opera-sim; nothing
is modelled here except the straight-line fits, which are labelled as fits.

    python3 -I analysis/paper_figs.py --runs campaign/out --out <paper>/figures
"""
import argparse
import collections
import csv
import glob
import json
import math
import os
import re
import statistics as st

import matplotlib
import matplotlib.ticker

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

# Validated categorical slots (light surface), chrome and an ordinal blue ramp.
SLOT = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
INK, INK2, GRID, AXIS, SURF = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#ffffff"
RAMP = {"650": "#0f4a96", "500": "#2370cd", "350": "#519ced", "250": "#84b9f3"}
MARK = ["o", "s", "^", "D", "v", "P", "X"]
VCOL = {"V1-32": SLOT[0], "V2-32": SLOT[1], "V3-32": SLOT[2], "V0": INK2}
VMARK = {"V1-32": "o", "V2-32": "s", "V3-32": "^", "V0": "D"}
VN = {"V0": "Zero", "V1-32": "One", "V2-32": "Two", "V3-32": "Three"}
VNAME = {"V0": "V0 (plaintext)", "V1-32": "V1-32", "V2-32": "V2-32", "V3-32": "V3-32"}

COL1, COL2 = 3.45, 7.16  # cas-dc column and text widths, inches

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["DejaVu Sans"], "font.size": 7.5,
    "axes.titlesize": 7.8, "axes.labelsize": 7.5, "legend.fontsize": 7,
    "xtick.labelsize": 7, "ytick.labelsize": 7,
    "axes.edgecolor": AXIS, "axes.linewidth": 0.6, "axes.labelcolor": INK2,
    "axes.titlecolor": INK, "axes.spines.top": False, "axes.spines.right": False,
    "xtick.color": AXIS, "ytick.color": AXIS, "xtick.labelcolor": INK2,
    "ytick.labelcolor": INK2, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
    "grid.color": GRID, "grid.linewidth": 0.6, "grid.linestyle": "-",
    "legend.frameon": False, "lines.linewidth": 1.5, "lines.markersize": 4.5,
    "pdf.fonttype": 42, "ps.fonttype": 42, "savefig.bbox": "tight",
    "savefig.pad_inches": 0.02, "figure.dpi": 150,
})


# ---------------------------------------------------------------- data

class Runs:
    """All summary rows and logs under the campaign output directory."""

    def __init__(self, root):
        self.root = root
        self.sum = {}
        self.logdir = {}
        # A configuration rerun in a later phase (e.g. the network sweep, rerun
        # as a2n with fixed step durations) replaces every row of the earlier run.
        for p in sorted(glob.glob(os.path.join(root, "*", "summary.csv"))):
            d = os.path.dirname(p)
            with open(p, newline="") as f:
                rows = list(csv.DictReader(f))
            for c in {r["config_id"] for r in rows}:
                for k in [k for k in self.sum if k[0] == c]:
                    del self.sum[k]
            for r in rows:
                self.sum[(r["config_id"], r["metric"])] = r
            for lp in glob.glob(os.path.join(d, "logs", "*.csv")):
                self.logdir[os.path.basename(lp)[:-4]] = lp
        self._logs = {}

    def v(self, cfg, metric, default=None):
        r = self.sum.get((cfg, metric))
        return float(r["value"]) if r else default

    def row(self, cfg, metric):
        return self.sum.get((cfg, metric))

    def ci(self, cfg, metric):
        r = self.sum.get((cfg, metric))
        if not r:
            return None
        return float(r["value"]), float(r["ci_lo"]), float(r["ci_hi"]), int(r["n"])

    def metrics(self, cfg):
        return {m: r for (c, m), r in self.sum.items() if c == cfg}

    def configs(self, pattern):
        rx = re.compile(pattern)
        return sorted({c for c, _ in self.sum if rx.fullmatch(c)})

    def log(self, cfg):
        if cfg not in self._logs:
            p = self.logdir.get(cfg)
            rows = []
            if p:
                with open(p, newline="") as f:
                    rows = list(csv.DictReader(f))
            self._logs[cfg] = rows
        return self._logs[cfg]


def per_auction(rows, pred, key):
    """Sum key(r) over rows that satisfy pred, per (restart, auction)."""
    out = collections.defaultdict(float)
    for r in rows:
        if r["auction"] != "-1" and pred(r):
            out[(r["restart"], r["auction"])] += key(r)
    return out


def med(xs):
    xs = list(xs)
    return st.median(xs) if xs else float("nan")


# ---------------------------------------------------------------- output helpers

class Out:
    def __init__(self, d):
        self.d = d
        os.makedirs(d, exist_ok=True)
        self.macros = collections.OrderedDict()
        self.written = []

    def m(self, name, value):
        assert re.fullmatch(r"[A-Za-z]+", name), name
        self.macros[name] = value

    def fig(self, fig, name):
        p = os.path.join(self.d, name)
        fig.savefig(p)
        plt.close(fig)
        self.written.append(name)
        print("wrote", p)

    def tab(self, name, lines):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write("% Generated by analysis/paper_figs.py from opera-sim runs.\n")
            f.write("\n".join(lines) + "\n")
        self.written.append(name)
        print("wrote", p)

    def close(self):
        p = os.path.join(self.d, "measured_values.tex")
        with open(p, "w") as f:
            f.write("% Generated by analysis/paper_figs.py from opera-sim runs; do not edit.\n")
            for k, v in self.macros.items():
                f.write(f"\\newcommand{{\\ms{k}}}{{{v}}}\n")
        print("wrote", p, len(self.macros), "macros")


def num(x, nd=1):
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "--"
    if abs(x) >= 1000 and nd <= 1:
        return f"{x:,.0f}".replace(",", "{,}")
    return f"{x:.{nd}f}"


def ms(x):
    """Format seconds as a LaTeX quantity with a sensible unit."""
    if x is None or math.isnan(x):
        return "--"
    if x >= 100:
        return f"{x:.0f}~s"
    if x >= 1:
        return f"{x:.2f}~s" if x < 10 else f"{x:.1f}~s"
    if x >= 0.01:
        return f"{x * 1000:.0f}~ms"
    if x >= 0.001:
        return f"{x * 1000:.1f}~ms"
    return f"{x * 1e6:.0f}~$\\mu$s"


def kb(b):
    if b >= 1e6:
        return f"{b / 1e6:.2f}~MB"
    if b >= 1e3:
        return f"{b / 1e3:.1f}~KB"
    return f"{b:.0f}~B"


def style_ax(ax, xgrid=True, ygrid=True):
    if ygrid:
        ax.yaxis.grid(True)
    if xgrid:
        ax.xaxis.grid(True)
    ax.set_axisbelow(True)


def fit_line(xs, ys):
    n = len(xs)
    if n < 2 or len(set(xs)) < 2:
        return float("nan"), float("nan"), float("nan")
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    b = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    a = my - b * mx
    ss = sum((y - (a + b * x)) ** 2 for x, y in zip(xs, ys))
    tot = sum((y - my) ** 2 for y in ys)
    return a, b, 1 - ss / tot if tot else 1.0


def letter(ax, s):
    ax.set_title(s, loc="left", fontsize=7.8, color=INK, pad=4)


# ================================================================ RQ2: scaling

VERS = ["V1-32", "V3-32", "V2-32"]
KS = [2, 4, 6, 10, 20]


def phases(R, cfg):
    """Median per-auction wall time of each phase, from the auctioneer and buyer spans."""
    rows = R.log(cfg)
    names = ["auction.offers", "auction.round", "auction.verify", "auction.total",
             "auction.admission", "auction.cert"]
    per = collections.defaultdict(lambda: collections.defaultdict(float))
    for r in rows:
        if r["kind"] == "span" and r["auction"] != "-1" and r["name"] in names:
            per[(r["restart"], r["auction"])][r["name"]] += int(r["wall_ns"]) / 1e9
    if not per:
        return None
    return {n: med(p[n] for p in per.values()) for n in names} | {"n": len(per)}


def fig_scaling(R, O):
    fig, axes = plt.subplots(1, 2, figsize=(COL2, 2.45), gridspec_kw={"width_ratios": [1.15, 1]})
    ax = axes[0]
    fits = {}
    for v in ["V0"] + VERS:
        ks = [2, 4, 6, 10, 20, 50, 100] if v == "V0" else KS
        pts = []
        for k in ks:
            c = R.ci(f"C2.1-{v}-k{k}", "T_auc.median_s")
            if c:
                pts.append((k, *c))
        if not pts:
            continue
        xs = [p[0] for p in pts if p[0] <= 20]
        ys = [p[1] for p in pts if p[0] <= 20]
        ax.errorbar([p[0] for p in pts if p[0] <= 20], ys,
                    yerr=[[p[1] - p[2] for p in pts if p[0] <= 20], [p[3] - p[1] for p in pts if p[0] <= 20]],
                    color=VCOL[v], marker=VMARK[v], ms=4.2, mec=SURF, mew=0.7, lw=1.4,
                    capsize=0, elinewidth=0.8, label=VNAME[v], zorder=3)
        if v != "V0" and len(xs) >= 3:
            a, b, r2 = fit_line(xs, ys)
            fits[v] = (a, b, r2)
    ax.set_xlabel("Admitted sellers $k$")
    ax.set_ylabel("Auction time $T_{\\mathsf{auc}}$ (s)")
    ax.set_xticks(KS)
    ax.set_xlim(0, 21.5)
    ax.set_ylim(0, None)
    style_ax(ax)
    ax.legend(loc="upper left", handlelength=1.8)
    letter(ax, "(a) Time against $k$ (LIN, $d=6$, LAN)")
    for v, (a, b, r2) in fits.items():
        O.m(f"Slope{VN[v]}", num(b, 2))
        O.m(f"Intercept{VN[v]}", num(a, 1))
        O.m(f"Rsq{VN[v]}", f"{r2:.4f}")
    # (b) phase breakdown at k = 20
    ax = axes[1]
    labels, data = [], []
    for v in VERS:
        p = phases(R, f"C2.1-{v}-k20")
        if p:
            labels.append(v)
            data.append(p)
    parts = [("auction.offers", "Offers: $\\pi^{\\mathsf{off}}$ generate and verify", RAMP["650"]),
             ("auction.round", "Tournament rounds", RAMP["350"]),
             ("auction.verify", "Buyer: certificate check", RAMP["250"])]
    ys = list(range(len(labels)))[::-1]
    for y, p in zip(ys, data):
        left = 0
        for key, _, col in parts:
            ax.barh(y, p[key], left=left, height=0.55, color=col, edgecolor=SURF, linewidth=0.8)
            left += p[key]
        ax.text(p["auction.total"] + 4, y, f"{p['auction.total']:.0f} s", va="center",
                fontsize=7, color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels(labels, color=INK)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.set_xlabel("Median time at $k=20$ (s)")
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    if data:
        ax.set_xlim(0, max(p["auction.total"] for p in data) * 1.18)
    ax.legend(handles=[Patch(color=c, label=l) for _, l, c in parts], loc="lower right",
              bbox_to_anchor=(1.0, 1.06), ncol=1, fontsize=6.6, handlelength=1.0)
    letter(ax, "(b) Phases at $k=20$")
    fig.tight_layout(w_pad=1.2)
    O.fig(fig, "fig_eval_scaling.pdf")
    for v, p in zip(labels, data):
        key = VN[v]
        c = R.ci(f"C2.1-{v}-k20", "T_auc.median_s")  # same value as the table
        tot = c[0] if c else p["auction.total"]
        O.m(f"TaucTwenty{key}", num(tot, 1))
        O.m(f"TaucTwenty{key}Int", f"{tot:.0f}")
        O.m(f"OffersTwenty{key}", num(p["auction.offers"], 1))
        O.m(f"RoundsTwenty{key}", num(p["auction.round"], 1))
        O.m(f"VerifyTwenty{key}", num(p["auction.verify"] * 1000, 0))
        O.m(f"OfferShareTwenty{key}", num(100 * p["auction.offers"] / p["auction.total"], 0))
    # table of T_auc for every version and k
    lines = []
    for v in ["V0"] + VERS:
        cells = [VNAME[v].replace("V0 (plaintext)", "V0 (ms)")]
        for k in KS:
            c = R.ci(f"C2.1-{v}-k{k}", "T_auc.median_s")
            if v == "V0":
                cells.append(num(c[0] * 1000, 2) if c else "--")
            else:
                cells.append(num(c[0], 2 if c and c[0] < 10 else 1) if c else "--")
        lines.append(" & ".join(cells) + r" \\")
    O.tab("tab_eval_scaling.tex", lines)
    for v in VERS:
        for k in KS:
            c = R.ci(f"C2.1-{v}-k{k}", "T_auc.median_s")
            if c:
                O.m(f"Tauc{VN[v]}k{'abcdefghijklmnopqrstuvwxyz'[KS.index(k)]}", num(c[0], 1))
    for k in (2, 4, 10, 20, 50, 100):
        c = R.ci(f"C2.1-V0-k{k}", "T_auc.median_s")
        if c:
            O.m(f"TaucZero{['two','four','ten','twenty','fifty','hundred'][[2,4,10,20,50,100].index(k)]}",
                ms(c[0]))
    # setup times
    for v in VERS:
        c = R.ci(f"C2.1-{v}-k20", "T_setup.median_s")
        if c:
            O.m(f"SetupTwenty{VN[v]}", num(c[0], 1))
    # key registration inside the setup: decode + verify one key proof (CPU)
    ver = [int(r["cpu_user_ns"]) / 1e9 for v in VERS for r in R.log(f"C2.1-{v}-k20")
           if r["auction"] == "-1" and r["name"] == "setup.keyproof_verify"]
    if ver:
        O.m("SetupKeyVer", num(st.mean(ver), 1))


def fig_params(R, O):
    """Time against d, w and |N| (k = 4)."""
    fig, axes = plt.subplots(1, 3, figsize=(COL2, 2.0))
    # (a) d
    ax = axes[0]
    ds = [1, 3, 6, 12, 20]
    pts = []
    for d in ds:
        cfg = "C2.1-V2-32-k4" if d == 6 else f"C2.2-V2-32-d{d}"
        p = phases(R, cfg)
        if p:
            pts.append((d, p["auction.total"], p["auction.offers"]))
    if pts:
        ax.plot([p[0] for p in pts], [p[1] for p in pts], color=VCOL["V2-32"], marker="s",
                mec=SURF, mew=0.7, label="Auction")
        ax.plot([p[0] for p in pts], [p[2] for p in pts], color=RAMP["650"], marker="o",
                mec=SURF, mew=0.7, label="Offers phase")
        a, b, r2 = fit_line([p[0] for p in pts], [p[2] for p in pts])
        O.m("OfferSlopeD", num(b, 2))
        O.m("TaucDone", num(pts[0][1], 1))
        O.m("TaucDtwenty", num(pts[-1][1], 1))
    ax.set_xlabel("Attributes $d$")
    ax.set_ylabel("Median time (s)")
    ax.set_xticks(ds)
    ax.set_ylim(0, None)
    ax.legend(loc="upper left")
    style_ax(ax)
    letter(ax, "(a) Attributes ($k=4$, V2-32)")
    # (b) w
    ax = axes[1]
    ws = [14, 16, 24, 32, 48, 64]
    pts = []
    for w in ws:
        cfg = "C2.1-V2-32-k4" if w == 32 else f"C2.3-V2-{w}"
        p = phases(R, cfg)
        if p:
            pts.append((w, p["auction.total"], p["auction.round"]))
    if pts:
        ax.plot([p[0] for p in pts], [p[1] for p in pts], color=VCOL["V2-32"], marker="s",
                mec=SURF, mew=0.7, label="Auction")
        ax.plot([p[0] for p in pts], [p[2] for p in pts], color=RAMP["350"], marker="o",
                mec=SURF, mew=0.7, label="Rounds phase")
        O.m("TaucWfourteen", num(pts[0][1], 1))
        O.m("TaucWsixtyfour", num(pts[-1][1], 1))
        O.m("TaucWmin", num(min(p[1] for p in pts), 1))
        O.m("TaucWmax", num(max(p[1] for p in pts), 1))
        O.m("RoundsWmin", num(min(p[2] for p in pts), 1))
        O.m("RoundsWmax", num(max(p[2] for p in pts), 1))
    ax.set_xlabel("Comparison width $w$ (bits)")
    ax.set_xticks([14, 24, 32, 48, 64])
    ax.set_ylim(0, None)
    ax.legend(loc="center right")
    style_ax(ax)
    letter(ax, "(b) Width ($k=4$, V2)")
    # (c) |N|
    ax = axes[2]
    bitsl = [1024, 2048, 3072]
    for v in VERS:
        pts = []
        for b in bitsl:
            cfg = f"C2.1-{v}-k4" if b == 3072 else f"C2.4-{v}-b{b}"
            c = R.ci(cfg, "T_auc.median_s")
            if c:
                pts.append((b, c[0]))
        if pts:
            ax.plot([p[0] for p in pts], [p[1] for p in pts], color=VCOL[v], marker=VMARK[v],
                    mec=SURF, mew=0.7, label=v)
            O.m(f"TaucNten{VN[v]}", num(pts[0][1], 2))
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda y, _: f"{y:g}"))
    ax.yaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
    ax.set_ylabel("$T_{\\mathsf{auc}}$ (s, log scale)")
    ax.set_xlabel("Modulus $|N|$ (bits)")
    ax.set_xticks(bitsl)
    ax.legend(loc="upper left")
    style_ax(ax)
    letter(ax, "(c) Modulus ($k=4$)")
    fig.tight_layout(w_pad=0.8)
    O.fig(fig, "fig_eval_params.pdf")


# ================================================================ RQ3: cost breakdown

STEPS = [("seller", "offer.gen", "$\\pi^{\\mathsf{off}}$ + offer, generate", "S"),
         ("auctioneer", "offer.verify", "$\\pi^{\\mathsf{off}}$ + offer, verify", "A"),
         ("seller", "round.pairing", "Target element $Y$ (pairings)", "S"),
         ("seller", "round.token_gen", "$\\pi^{\\mathsf{tok}}$ generate", "S"),
         ("seller", "round.token_verify", "$\\pi^{\\mathsf{tok}}$ verify", "S"),
         ("seller", "round.crosskey_gen", "$\\pi^{\\mathsf{xk}}$ generate", "S"),
         ("seller", "round.crosskey_verify", "$\\pi^{\\mathsf{xk}}$ verify", "S"),
         ("seller", "round.extract", "Extract $v$ (BSGS)", "S"),
         ("seller", "round.commit", "Commit to $v$ (Pedersen)", "S"),
         ("seller", "round.inproof_gen", "$\\pi^{\\mathsf{in}}$ generate", "S"),
         ("comparator", "round.inproof_verify", "$\\pi^{\\mathsf{in}}$ verify, recompute $Y$", "C"),
         ("comparator", "round.compare", "Open commitments, compare", "C"),
         ("comparator", "round.receipt_gen", "Receipt and $\\chi$, generate", "C"),
         ("auctioneer", "round.receipt_verify", "Receipt and $\\chi$, verify", "A")]


def span_stats(R, cfg):
    d = collections.defaultdict(list)
    for r in R.log(cfg):
        if r["kind"] == "span":
            d[(r["role"], r["name"])].append(int(r["cpu_user_ns"]) / 1e6 or int(r["wall_ns"]) / 1e6)
    return d


def fig_steps(R, O):
    cfgs = [(v, f"C2.1-{v}-k10") for v in VERS]
    stats = {v: span_stats(R, c) for v, c in cfgs}
    ops = [s for s in STEPS if any(stats[v].get((s[0], s[1])) for v in VERS)]
    fig, ax = plt.subplots(figsize=(COL1, 3.3))
    ys = list(range(len(ops)))[::-1]
    dodge = {"V1-32": 0.22, "V3-32": 0.0, "V2-32": -0.22}
    lines = []
    for v in VERS:
        for y, (role, name, label, who) in zip(ys, ops):
            xs = stats[v].get((role, name))
            if xs:
                ax.scatter(med(xs), y + dodge[v], s=16, marker=VMARK[v], color=VCOL[v],
                           edgecolors=SURF, linewidths=0.6, zorder=3)
    for role, name, label, who in ops:
        cells = [label.replace("$\\pi", "$\\pi"), who]
        for v in VERS:
            xs = stats[v].get((role, name))
            cells.append(num(med(xs), 1 if med(xs) < 100 else 0) if xs else "--")
        lines.append(" & ".join(cells) + r" \\")
    ax.set_xscale("log")
    ax.set_yticks(ys)
    ax.set_yticklabels([o[2] for o in ops], color=INK, fontsize=6.6)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.grid(True)
    ax.set_axisbelow(True)
    ax.set_ylim(-0.6, len(ops) - 0.4)
    ax.set_xlabel("Median CPU time per call (ms, log scale)")
    ax.legend(handles=[Line2D([0], [0], lw=0, marker=VMARK[v], color=VCOL[v], mec=SURF, ms=5,
                              label=v) for v in VERS], loc="lower left", bbox_to_anchor=(0, 1.0),
              ncol=3, handletextpad=0.2, columnspacing=1.0)
    fig.tight_layout()
    O.fig(fig, "fig_eval_steps.pdf")
    O.tab("tab_eval_steps.tex", lines)
    s2 = stats["V2-32"]
    for key, nm in [("round.token_verify", "TokVer"), ("round.token_gen", "TokGen"),
                    ("round.pairing", "Pair"), ("round.crosskey_gen", "XkGen"),
                    ("round.crosskey_verify", "XkVer"), ("round.extract", "Extract"),
                    ("round.inproof_gen", "InGen")]:
        if s2.get(("seller", key)):
            O.m(f"Step{nm}", num(med(s2[("seller", key)]), 0))
    for key, role, nm in [("offer.gen", "seller", "OffGen"), ("offer.verify", "auctioneer", "OffVer"),
                          ("round.inproof_verify", "comparator", "InVer"),
                          ("round.receipt_gen", "comparator", "RcptGen"),
                          ("round.receipt_verify", "auctioneer", "RcptVer")]:
        if s2.get((role, key)):
            O.m(f"Step{nm}", num(med(s2[(role, key)]), 0 if med(s2[(role, key)]) >= 10 else 1))


ABL = [("V1-32", "C2.1-V1-32-k4", "V1-32: score committed directly"),
       ("V3-32", "C2.1-V3-32-k4", "V3-32: direct score + $\\pi^{\\mathsf{in}}$"),
       ("V2/-tok", "C3.2-V2-tok", "V2 without $\\pi^{\\mathsf{tok}}$"),
       ("V2/-xk", "C3.2-V2-xk", "V2 without $\\pi^{\\mathsf{xk}}$"),
       ("V2/-in", "C3.2-V2-in", "V2 without $\\pi^{\\mathsf{in}}$"),
       ("V2-32", "C2.1-V2-32-k4", "V2-32: full OPERA")]


def boot_median_ci(xs, n=2000, seed=1):
    import random
    rng = random.Random(seed)
    meds = sorted(st.median(rng.choices(xs, k=len(xs))) for _ in range(n))
    return meds[int(0.025 * n)], meds[int(0.975 * n) - 1]


def round_samples(R, cfg):
    """Per-round wall times (s) and per-round CPU of all round steps (s)."""
    walls, cpu = [], collections.defaultdict(float)
    for r in R.log(cfg):
        if r["auction"] == "-1" or r["kind"] != "span":
            continue
        if r["name"] == "auction.round":
            walls.append(int(r["wall_ns"]) / 1e9)
        elif r["name"].startswith("round."):
            cpu[(r["restart"], r["auction"], r["round"])] += int(r["cpu_user_ns"]) / 1e9
    return walls, list(cpu.values())


def fig_ablation(R, O):
    items = []
    for key, cfg, label in ABL:
        walls, cpu = round_samples(R, cfg)
        if walls:
            lo, hi = boot_median_ci(walls)
            items.append((key, label, st.median(walls), phases(R, cfg)["auction.total"], cfg, lo, hi,
                          st.median(cpu) if cpu else float("nan")))
    if not items:
        return
    fig, ax = plt.subplots(figsize=(COL1, 1.95))
    ys = list(range(len(items)))[::-1]
    for y, it in zip(ys, items):
        col = VCOL.get(it[0], RAMP["350"])
        ax.barh(y, it[2], height=0.55, color=col)
        ax.errorbar(it[2], y, xerr=[[it[2] - it[5]], [it[6] - it[2]]], fmt="none", ecolor=INK,
                    elinewidth=0.8, capsize=2)
        ax.text(it[6] + 0.06, y, f"{it[2]:.2f} s", va="center", fontsize=6.8, color=INK)
    ax.set_yticks(ys)
    ax.set_yticklabels([it[1] for it in items], color=INK, fontsize=6.8)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.set_xlim(0, max(it[6] for it in items) * 1.22)
    ax.set_xlabel("Median time per tournament round (s), $k=4$")
    fig.tight_layout()
    O.fig(fig, "fig_eval_ablation.pdf")
    for v in VERS:
        full = phases(R, f"C2.1-{v}-k4")
        cur = phases(R, f"C3.3-{v}-curve")
        if full and cur:
            O.m(f"MemberTauc{VN[v]}", num(cur["auction.total"], 1))
            O.m(f"MemberTauc{VN[v]}Full", num(full["auction.total"], 1))
            O.m(f"MemberSave{VN[v]}", num(100 * (1 - cur["auction.total"] / full["auction.total"]), 0))
            O.m(f"MemberOffers{VN[v]}", num(cur["auction.offers"], 1))
            O.m(f"MemberOffers{VN[v]}Full", num(full["auction.offers"], 1))
    full_cpu = [it[7] for it in items if it[0] == "V2-32"]
    for key, label, per_round, tot, cfg, lo, hi, cpu in items:
        nm = {"V1-32": "One", "V3-32": "Three", "V2/-tok": "NoTok", "V2/-xk": "NoXk",
              "V2/-in": "NoIn", "V2-32": "Two"}[key]
        O.m(f"Round{nm}", num(per_round, 2))
        O.m(f"RoundLo{nm}", num(lo, 2))
        O.m(f"RoundHi{nm}", num(hi, 2))
        O.m(f"RoundCpu{nm}", num(cpu, 1))
        if full_cpu and key.startswith("V2/"):
            O.m(f"CpuSave{nm}", num(full_cpu[0] - cpu, 1))
        if key == "V2-32":
            r3 = [it for it in items if it[0] == "V3-32"]
            if r3:
                O.m("AffineRoundCost", num(per_round - r3[0][2], 2))
                O.m("AffineCpuCost", num(cpu - r3[0][7], 1))
        O.m(f"AblTauc{nm}", num(tot, 1))


ROLES = [("seller", "Seller (mean)"), ("auctioneer", "Auctioneer"),
         ("comparator", "Comparator"), ("buyer", "Buyer")]


def party_costs(R, cfg):
    """Median per-auction CPU seconds and bytes sent, by role (sellers: mean per seller)."""
    rows = R.log(cfg)
    cpu = collections.defaultdict(lambda: collections.defaultdict(float))
    sent = collections.defaultdict(lambda: collections.defaultdict(float))
    recv = collections.defaultdict(lambda: collections.defaultdict(float))
    nsell = collections.defaultdict(set)
    for r in rows:
        if r["auction"] == "-1":
            continue
        a = (r["restart"], r["auction"])
        if r["kind"] == "cpu" and r["name"] == "party.cpu":
            cpu[a][r["role"]] += (int(r["cpu_user_ns"]) + int(r["cpu_sys_ns"])) / 1e9
            if r["role"] == "seller":
                nsell[a].add(r["party"])
        if r["kind"] == "traffic" and r["name"] == "msg.total":
            sent[a][r["role"]] += int(r["bytes_sent"])
            recv[a][r["role"]] += int(r["bytes_recv"])
    out = {}
    for role, _ in ROLES:
        div = (lambda a: max(1, len(nsell[a]))) if role == "seller" else (lambda a: 1)
        out[role] = (med(cpu[a][role] / div(a) for a in cpu),
                     med(sent[a][role] / div(a) for a in sent),
                     med(recv[a][role] / div(a) for a in recv))
    out["total_bytes"] = med(sum(sent[a].values()) for a in sent)
    out["total_cpu"] = med(sum(cpu[a][r] * (len(nsell[a]) if r == "seller" else 1)
                               for r, _ in ROLES) / 1 for a in cpu)
    return out


# role colours: distinct from the version colours (SLOT[0..2])
RCOL = {"seller": SLOT[6], "auctioneer": SLOT[4], "comparator": SLOT[5], "buyer": INK2}


def fig_party(R, O):
    """Per-role CPU and bytes against k for V2-32."""
    fig, axes = plt.subplots(1, 2, figsize=(COL2, 2.1))
    lines = []
    for i, (role, label) in enumerate(ROLES):
        xs, cp, by = [], [], []
        for k in KS:
            pc = party_costs(R, f"C2.1-V2-32-k{k}")
            if pc[role][0] == pc[role][0]:
                xs.append(k)
                cp.append(pc[role][0])
                by.append(pc[role][1] / 1e3)
        col = RCOL[role]
        axes[0].plot(xs, cp, color=col, marker=MARK[i], mec=SURF, mew=0.7, label=label)
        axes[1].plot(xs, by, color=col, marker=MARK[i], mec=SURF, mew=0.7, label=label)
        lines.append(Line2D([0], [0], color=col, marker=MARK[i], mec=SURF, mew=0.7, label=label))
    for ax, yl, t in ((axes[0], "CPU time per auction (s)", "(a) Computation by role (V2-32)"),
                      (axes[1], "Bytes sent per auction (KB)", "(b) Communication by role (V2-32)")):
        ax.set_xlabel("Admitted sellers $k$")
        ax.set_ylabel(yl)
        ax.set_xticks(KS)
        ax.set_yscale("log")
        style_ax(ax)
        letter(ax, t)
    fig.legend(handles=lines, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=4, fontsize=6.8,
               columnspacing=1.4)
    fig.tight_layout(w_pad=1.2)
    O.fig(fig, "fig_eval_party.pdf")
    lines = []
    # table: per-role CPU and bytes at k = 4 and k = 20, every version
    for v in VERS:
        for k in (4, 20):
            pc = party_costs(R, f"C2.1-{v}-k{k}")
            cells = [v, str(k)]
            for role, _ in ROLES:
                cells.append(num(pc[role][0], 1 if pc[role][0] < 100 else 0))
            for role, _ in ROLES:
                cells.append(num(pc[role][1] / 1e3, 1 if pc[role][1] < 1e5 else 0))
            cells.append(num(pc["total_bytes"] / 1e6, 2))
            lines.append(" & ".join(cells) + r" \\")
            if v == "V2-32":
                O.m(f"TotalMB{'Four' if k == 4 else 'Twenty'}", num(pc["total_bytes"] / 1e6, 2))
                O.m(f"AucCPU{'Four' if k == 4 else 'Twenty'}", num(pc["auctioneer"][0], 0))
                O.m(f"SellCPU{'Four' if k == 4 else 'Twenty'}", num(pc["seller"][0], 1))
                O.m(f"CmpCPU{'Four' if k == 4 else 'Twenty'}", num(pc["comparator"][0], 1))
                O.m(f"BuyCPU{'Four' if k == 4 else 'Twenty'}", num(pc["buyer"][0] * 1000, 0))
                O.m(f"SellKB{'Four' if k == 4 else 'Twenty'}", num(pc["seller"][1] / 1e3, 0))
                O.m(f"AucKB{'Four' if k == 4 else 'Twenty'}", num(pc["auctioneer"][1] / 1e3, 0))
                if k == 20:
                    rows = R.log(f"C2.1-{v}-k{k}")
                    ov = per_auction(rows, lambda r: r["kind"] == "span" and r["name"] == "offer.verify"
                                     and r["role"] == "auctioneer", lambda r: int(r["cpu_user_ns"]) / 1e9)
                    if ov and pc["auctioneer"][0] > 0:
                        O.m("AucOfferShareTwenty", num(100 * med(ov.values()) / pc["auctioneer"][0], 0))
    O.tab("tab_eval_party.tex", lines)


MICRO = [("Pairing $e(\\cdot,\\cdot)$", "pairing", None),
         ("$\\mathbb{G}$ exponentiation (full exponent)", "g1.exp", None),
         ("$\\mathbb{G}$ exponentiation (fixed base)", "g1.exp_fixed_base", None),
         ("BGN encryption", "bgn.enc", None),
         ("Decode with subgroup membership check", "g1.decode_full", None),
         ("Decode with curve check only", "g1.decode_curve", None),
         ("BSGS extraction, early exit / constant time", "bsgs.early_exit", "bsgs.constant_time"),
         ("BGN key generation", "C7.2:bgn.keygen_3072", None),
         ("Key-validity proof, generate / verify", "C7.2:keyproof.gen_3072", "C7.2:keyproof.verify_3072"),
         ("Offer + $\\pi^{\\mathsf{off}}$ ($d=6$), generate / verify", "offer.gen_d6", "offer.verify_d6"),
         ("$\\pi^{\\mathsf{tok}}$, generate / verify", "token.gen", "token.verify"),
         ("$\\pi^{\\mathsf{xk}}$, generate / verify", "crosskey.gen", "crosskey.verify"),
         ("Round target element $Y$ (two pairings)", "round.pairing", None),
         ("$\\pi^{\\mathsf{in}}$, generate / verify", "inproof.gen", "inproof.verify"),
         ("Pedersen commitment", "pedersen.commit", None),
         ("$\\chi$ range proof ($w=32$), generate / verify", "chi.gen_w32", "chi.verify_w32"),
         ("Receipt, generate / verify", "receipt.gen", "receipt.verify")]


def tab_micro(R, O):
    lines = []

    def get(key):
        if key.startswith("C7.2:"):
            cfg, m = "C7.2-3072", key[5:]
        else:
            cfg, m = "C3.1-3072", key
        r = R.row(cfg, m + ".median_ms")
        if not r:
            return None, None, None
        size = re.search(r"size=(\d+)B", r["note"] or "")
        return float(r["value"]), int(r["n"]), int(size.group(1)) if size else None

    for label, a, b in MICRO:
        va, na, sa = get(a)
        if va is None:
            continue
        cell = num(va, 2 if va < 10 else (1 if va < 100 else 0))
        if b:
            vb, nb, sb = get(b)
            cell += " / " + (num(vb, 2 if vb < 10 else (1 if vb < 100 else 0)) if vb is not None else "--")
            sa = sb or sa
        size = kb(sa).replace("~", "\\,") if sa and "target element" not in label else "--"
        lines.append(f"{label} & {cell} & {size} \\\\")
    O.tab("tab_eval_micro.tex", lines)
    for key, nm in [("pairing", "Pairing"), ("g1.exp", "Exp"), ("g1.decode_full", "DecFull"),
                    ("g1.decode_curve", "DecCurve"), ("bgn.enc", "Enc"),
                    ("offer.gen_d6", "MicroOffGen"), ("offer.verify_d6", "MicroOffVer"),
                    ("token.gen", "MicroTokGen"), ("token.verify", "MicroTokVer"),
                    ("crosskey.gen", "MicroXkGen"), ("crosskey.verify", "MicroXkVer"),
                    ("chi.gen_w32", "ChiGen"), ("chi.verify_w32", "ChiVer"),
                    ("receipt.verify", "MicroRcptVer")]:
        v, n, s = get(key)
        if v is not None:
            O.m(key and nm, num(v, 2 if v < 10 else (1 if v < 100 else 0)))
            if s:
                O.m(nm + "Size", kb(s))
    for bits in (1024, 2048, 3072):
        word = {1024: "One", 2048: "Two", 3072: "Three"}[bits]
        for m, nm in [("bgn.keygen", "Keygen"), ("keyproof.gen", "KpGen"),
                      ("keyproof.verify", "KpVer"), ("bgn.precompute_bsgs", "Bsgs")]:
            v = R.v(f"C7.2-{bits}", f"{m}_{bits}.median_ms")
            if v is not None:
                O.m(f"{nm}{word}", (num(v / 1000, 2) + "~s") if v >= 1000 else (num(v, 0) + "~ms"))
        r = R.row(f"C7.2-{bits}", f"keyproof.gen_{bits}.median_ms")
        if r:
            s = re.search(r"size=(\d+)B", r["note"] or "")
            if s:
                O.m(f"KpSize{word}", kb(int(s.group(1))))
        v = R.v(f"C7.2-{bits}", f"pk_bytes_{bits}")
        if v:
            O.m(f"PkSize{word}", kb(v))


# ================================================================ RQ4: network

RTTS = ["0.3", "25", "50", "100", "200"]
TCOL = {"LIN": SLOT[1], "BKT": SLOT[6]}
TMARK = {"LIN": "s", "BKT": "D"}


def fig_network(R, O):
    fig, axes = plt.subplots(1, 3, figsize=(COL2, 2.05), gridspec_kw={"width_ratios": [1, 1, 1.05]})
    for t in ("LIN", "BKT"):
        pts, rpts = [], []
        for r in RTTS:
            c = R.ci(f"C5.1-{t}-k8-rtt{r}", "T_auc.median_s")
            q = R.ci(f"C5.1-{t}-k8-rtt{r}", "T_rounds.median_s")
            if c:
                pts.append((float(r), *c))
            if q:
                rpts.append((float(r), q[0]))
        if not pts:
            continue
        lab = "Linear (LIN)" if t == "LIN" else "Bracket (BKT)"
        axes[0].errorbar([p[0] for p in pts], [p[1] for p in pts],
                         yerr=[[p[1] - p[2] for p in pts], [p[3] - p[1] for p in pts]],
                         color=TCOL[t], marker=TMARK[t], mec=SURF, mew=0.7, ms=4.2, capsize=0,
                         elinewidth=0.8, label=lab)
        axes[1].plot([p[0] for p in rpts], [p[1] for p in rpts], color=TCOL[t], marker=TMARK[t],
                     mec=SURF, mew=0.7, label=lab)
        if len(pts) >= 3:
            a, b, r2 = fit_line([p[0] / 1000 for p in pts], [p[1] for p in pts])
            word = "Lin" if t == "LIN" else "Bkt"
            O.m(f"RttSlope{word}", num(b, 1))
            O.m(f"RttRsq{word}", f"{r2:.3f}")
            O.m(f"TaucLan{word}", num(pts[0][1], 1))
            O.m(f"TaucHundred{word}", num([p for p in pts if p[0] == 100][0][1], 1) if any(p[0] == 100 for p in pts) else "--")
            O.m(f"TaucTwoHundred{word}", num(pts[-1][1], 1))
            # extra seconds per tournament round per 100 ms of RTT
            if rpts and len(rpts) >= 3:
                a2, b2, _ = fit_line([p[0] / 1000 for p in rpts], [p[1] for p in rpts])
                rounds = 7 if t == "LIN" else 3
                O.m(f"PerRoundHundred{word}", num(b2 * 0.1 / rounds, 2))
                O.m(f"RoundRtts{word}", num(b2 / rounds, 1))
    for ax, yl, tt in ((axes[0], "Auction time $T_{\\mathsf{auc}}$ (s)", "(a) Auction time, $k=8$, V2-32"),
                       (axes[1], "Rounds phase (s)", "(b) Tournament rounds, $k=8$")):
        ax.set_xlabel("Round-trip time (ms)")
        ax.set_ylabel(yl)
        ax.set_xticks([0, 50, 100, 200])
        ax.set_ylim(0, None)
        style_ax(ax)
        letter(ax, tt)
    axes[0].legend(loc="lower right")
    # (c) jitter and loss at 50 ms
    ax = axes[2]
    cases = [("C5.2-j0-l0", "no jitter, no loss"), ("C5.2-j10-l0", "10% jitter"),
             ("C5.2-j0-l0.1", "0.1% loss"), ("C5.2-j0-l1", "1% loss"),
             ("C5.2-j10-l1", "10% jitter, 1% loss")]
    ys = list(range(len(cases)))[::-1]
    got = []
    for y, (cfg, lab) in zip(ys, cases):
        c = R.ci(cfg, "T_auc.median_s")
        if c:
            ax.plot([c[1], c[2]], [y, y], color=RAMP["350"], lw=1.6, solid_capstyle="round")
            ax.scatter([c[0]], [y], s=18, color=RAMP["650"], edgecolors=SURF, linewidths=0.6, zorder=3)
            got.append((lab, c))
    ax.set_yticks(ys)
    ax.set_yticklabels([c[1] for c in cases], color=INK, fontsize=6.8)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.set_xlabel("$T_{\\mathsf{auc}}$ (s), median and range")
    letter(ax, "(c) Jitter and loss, $k=4$, 50 ms")
    fig.tight_layout(w_pad=0.9)
    O.fig(fig, "fig_eval_network.pdf")
    for (lab, c), nm in zip(got, ["Base", "Jit", "LossLow", "LossHigh", "JitLoss"]):
        O.m(f"Net{nm}", num(c[0], 1))
    if got:
        O.m("NetN", str(min(c[3] for _, c in got)))
    rows = [(R.row(c, "winner_match"), R.row(c, "completed")) for c, _ in cases[1:]]
    if all(w and d for w, d in rows):
        if all(float(w["value"]) == 1 and float(d["value"]) == 1 for w, d in rows):
            O.m("NetAllN", str(sum(int(w["n"]) for w, _ in rows)))
        else:
            O.m("NetAllN", "\\TBD{not all jitter/loss auctions completed correctly}")
    for cfg, nm in [("C5.2-j0-l1", "LossHigh"), ("C5.2-j10-l1", "JitLoss")]:
        v = R.v(cfg, "completed")
        if v is not None:
            O.m(f"NetDone{nm}", num(100 * v, 0))


# ================================================================ RQ5: concurrency and scale

def auctioneer_util(R, cfg, cores=2):
    """Auctioneer CPU time over (cores x batch makespan), averaged over restarts."""
    cpu = collections.defaultdict(float)
    span = {}
    for r in R.log(cfg):
        rs = r["restart"]
        if r["kind"] == "cpu" and r["name"] == "party.cpu" and r["party"] == "auctioneer":
            cpu[rs] += (int(r["cpu_user_ns"] or 0) + int(r["cpu_sys_ns"] or 0)) / 1e9
        elif r["kind"] == "span" and r["name"] == "auction.total":
            s0 = int(r["t_start_ns"])
            e0 = s0 + int(r["wall_ns"])
            lo, hi = span.get(rs, (s0, e0))
            span[rs] = (min(lo, s0), max(hi, e0))
    us = [cpu[rs] / (cores * (hi - lo) / 1e9) for rs, (lo, hi) in span.items() if hi > lo and rs in cpu]
    return sum(us) / len(us) if us else None


def fig_concurrency(R, O):
    cs = [1, 2, 4, 8]
    pts = []
    for c in cs:
        th = R.ci(f"C6.1-c{c}", "throughput_auctions_per_s")
        lat = R.v(f"C6.1-c{c}", "latency.median_s")
        p95 = R.v(f"C6.1-c{c}", "latency.p95_s")
        ut = R.v(f"C6.1-c{c}", "auc_cmp_cpu_utilisation")
        rt = R.v(f"C6.1-c{c}", "round_time.median_s")
        if th:
            pts.append((c, th[0] * 3600, lat, p95, ut, rt))
    if not pts:
        return
    fig, axes = plt.subplots(1, 2, figsize=(COL1, 1.85))
    ax = axes[0]
    ax.plot([p[0] for p in pts], [p[1] for p in pts], color=RAMP["650"], marker="o", mec=SURF, mew=0.7)
    ax.set_xlabel("Concurrent auctions $c$")
    ax.set_ylabel("Auctions per hour")
    ax.set_xticks(cs)
    ax.set_ylim(0, None)
    style_ax(ax)
    letter(ax, "(a) Throughput")
    ax = axes[1]
    ax.plot([p[0] for p in pts], [p[2] for p in pts], color=SLOT[1], marker="s", mec=SURF, mew=0.7, label="median")
    ax.plot([p[0] for p in pts], [p[3] for p in pts], color=SLOT[1], marker="s", mec=SURF, mew=0.7,
            ls=(0, (3, 2)), lw=1.1, label="p95")
    ax.set_xlabel("Concurrent auctions $c$")
    ax.set_ylabel("Latency per auction (s)")
    ax.set_xticks(cs)
    ax.set_ylim(0, None)
    ax.legend(loc="upper left")
    style_ax(ax)
    letter(ax, "(b) Latency")
    fig.tight_layout(w_pad=0.8)
    O.fig(fig, "fig_eval_concurrency.pdf")
    words = {1: "One", 2: "Two", 4: "Four", 8: "Eight"}
    lines = []
    for c, th, lat, p95, ut, rt in pts:
        au = auctioneer_util(R, f"C6.1-c{c}")
        O.m(f"Thr{words[c]}", num(th, 0))
        O.m(f"Lat{words[c]}", num(lat, 1))
        O.m(f"Util{words[c]}", num(100 * ut, 0) if ut is not None else "--")
        O.m(f"AucUtil{words[c]}", num(100 * au, 0) if au is not None else "--")
        lines.append(f"{c} & {num(th, 0)} & {num(lat, 1)} & {num(p95, 1)} & "
                     f"{num(100 * au, 0) if au is not None else '--'} & "
                     f"{num(100 * ut, 0) if ut is not None else '--'} \\\\")
    O.tab("tab_eval_concurrency.tex", lines)
    # shared sellers
    lines = []
    for m in (1, 2, 4):
        cfg = f"C6.3-m{m}"
        v = R.v(cfg, "latency.median_s")
        th = R.v(cfg, "throughput_auctions_per_s")
        if v is not None:
            O.m(f"SharedLat{words[m]}", num(v, 1))
            O.m(f"SharedThr{words[m]}", num(th * 3600, 0))


# ================================================================ RQ6: security

ATTACKS = [
    ("A01", "Key registration", "Non-Blum modulus in the registered key"),
    ("A02", "Key registration", "Key element $Z_2 \\neq e(g,g)^{q_1}$"),
    ("A03", "Offer", "Attribute out of range ($x_1 = M_1 + 1$)"),
    ("A04", "Offer", "Score above $B_r$ with in-range attributes"),
    ("A05", "Offer", "Ciphertext altered after the proof"),
    ("A06", "Offer", "Element outside the order-$N$ group"),
    ("A18", "Offer", "Offer proof bound to another session"),
    ("A26", "Offer", "Second offer from the same seller"),
    ("A28", "Offer", "Malformed encodings (fuzzed)"),
    ("A29", "Offer", "Flood of invalid offers"),
    ("A21", "Admission", "Different policy sent to one seller"),
    ("A22", "Admission", "Admission drops an accepted offer"),
    ("A23", "Admission", "Order not derived from the beacon"),
    ("A07", "Round", "Token re-randomises a substituted score"),
    ("A08", "Round", "Mask $\\alpha = 0$"),
    ("A09", "Round", "Offset $\\beta > E_{\\max}$"),
    ("A10", "Round", "Cross-key message encrypts $\\alpha + 1$"),
    ("A19", "Round", "Round proofs bound to another session"),
    ("A20", "Round", "Duplicated, retagged or truncated tokens"),
    ("A11", "Round", "Commitment to $v+1$ with an input proof"),
    ("A27", "Round", "Opening differs from the commitment"),
    ("A12", "Round", "Comparator flips $\\gamma$"),
    ("A16", "Round", "Round order changed"),
    ("A17", "Round", "Seller stops responding"),
    ("A24", "Round", "Selective abort before a comparison"),
    ("A13", "Certificate", "Certificate names a false winner"),
    ("A14", "Certificate", "Receipt outcome $\\gamma$ modified"),
    ("A15", "Certificate", "Receipt of a different pair"),
    ("A25", "Certificate", "Certificate altered after signing"),
    ("A30", "Liveness", "Delay just below the timeout (honest)"),
]
AVERS = ["V1-32", "V3-32", "V2-32"]


def atk(R, v, a, metric):
    return R.ci(f"E8.1-{v}-{a}-k4", metric)


def detected_by(R, v, a):
    """The check that fired, from the per-run fault notes."""
    hows = collections.Counter()
    for r in R.log(f"E8.1-{v}-{a}-k4"):
        if r["kind"] == "value" and r["name"] == "fault.detected" and r["value"] not in ("", "0"):
            m = re.search(r"how=(\w+)\s*(.*)$", r["note"] or "")
            if m:
                why = m.group(2).strip()
                why = re.sub(r"^phase=(\S+) check=", r"\1: ", why).replace("check=", "")
                hows[why or m.group(1)] += 1
    return hows.most_common(1)[0][0] if hows else ""


def short_check(why):
    """Compact name of the check that fired, for the table."""
    why = why.replace("zk: verification failed: ", "")
    why = re.sub(r"(pi_\w+): \w+: challenge$", r"\1", why)
    why = re.sub(r"^offer: offer: challenge$", "offer: pi_off", why)
    why = re.sub(r"^registration: key: (\w+)$", r"registration: key proof (\1)", why)
    why = re.sub(r"^round: decode/signature commit: .*signature$", "round: commitment signature", why)
    why = re.sub(r"^cert: receipt of round \d+ does not match.*$", "cert: receipt does not match schedule", why)
    why = re.sub(r"^cert: winner does not follow.*$", "cert: winner not implied by receipts", why)
    why = re.sub(r"^admission: order not derived from the beacon$", "admission: order not from beacon", why)
    return why


def tab_attacks(R, O):
    lines = []
    total = {v: [0, 0] for v in AVERS}
    ttrs = []
    for a, phase, desc in ATTACKS:
        cells = [a, desc]
        for v in AVERS:
            if a == "A30":
                c = atk(R, v, a, "A30.accepted")
                if c:
                    cells.append(f"{round(c[0] * c[3])}/{c[3]}\\,acc.")
                else:
                    cells.append("n/a")
                continue
            d = atk(R, v, a, "detection_rate")
            if not d:
                cells.append("n/a")
                continue
            det = round(d[0] * d[3])
            att = atk(R, v, a, "attribution_accuracy")
            ok = att and round(att[0] * att[3]) == det
            cells.append(f"{det}/{d[3]}" + ("" if ok else "$^{\\ast}$"))
            total[v][0] += det
            total[v][1] += d[3]
        t = atk(R, "V2-32", a, "TTR.median_s") or atk(R, "V3-32", a, "TTR.median_s") or atk(R, "V1-32", a, "TTR.median_s")
        cells.append(("at reg." if t[0] <= 0 else ms(t[0])) if t else "--")
        why = short_check(detected_by(R, "V2-32", a) or detected_by(R, "V3-32", a) or detected_by(R, "V1-32", a))
        cells.append("\\texttt{" + tex_escape(why[:38]).replace("σ", "$\\sigma$") + "}" if why else "--")
        lines.append(" & ".join(cells) + r" \\")
        if t:
            ttrs.append((a, phase, t[0]))
    O.tab("tab_eval_attacks.tex", lines)
    classes = {v: sum(1 for a, _, _ in ATTACKS if a != "A30" and atk(R, v, a, "detection_rate")) for v in AVERS}
    for v in AVERS:
        O.m(f"AtkDet{VN[v]}", str(total[v][0]))
        O.m(f"AtkRuns{VN[v]}", str(total[v][1]))
        O.m(f"AtkClasses{VN[v]}", str(classes[v]))
    O.m("AtkClassesAll", str(len(ATTACKS) - 1))
    fl = atk(R, "V2-32", "A29", "reject_cpu_per_invalid_offer_s")
    if fl:
        O.m("FloodCPU", ms(fl[0]))
    c30 = atk(R, "V2-32", "A30", "A30.accepted")
    if c30:
        O.m("AtkAccThirty", f"{round(c30[0] * c30[3])} of {c30[3]}")
    inj = atk(R, "V2-32", "A24", "injected")
    if inj:
        O.m("AtkInjTwentyFour", str(round(inj[0] * inj[3])))
        O.m("AtkAucTwentyFour", str(inj[3]))
    ft = atk(R, "V2-32", "A29", "T_auc.median_s")
    if ft:
        O.m("FloodTauc", num(ft[0], 0))
    return ttrs


def tex_escape(s):
    return (s.replace("\\", "/").replace("_", "\\_").replace("&", "\\&").replace("%", "\\%")
            .replace("#", "\\#").replace("$", "\\$").replace("{", "(").replace("}", ")"))


PHCOL = {"Key registration": RAMP["250"], "Offer": RAMP["350"], "Admission": RAMP["500"],
         "Round": SLOT[1], "Certificate": SLOT[6]}


TTR_GROUPS = {"Offer": ["A03", "A04", "A05", "A06", "A18", "A26"],
              "Proof": ["A07", "A08", "A09", "A10", "A11", "A19"],
              "Timeout": ["A17", "A24"],
              "Cert": ["A13", "A14", "A15", "A25"]}


def fig_ttr(R, O, ttrs):
    if not ttrs:
        return
    # classes rejected at the moment of injection (registration) cannot be
    # drawn on a log scale; the text and the table name them
    zero = [a for a, _, t in ttrs if t <= 0]
    O.m("TtrZero", " and ".join(zero) if zero else "none")
    for g, cls in TTR_GROUPS.items():
        v = sorted(t for a, _, t in ttrs if a in cls and t > 0)
        if v:
            O.m(f"Ttr{g}Lo", ms(v[0]))
            O.m(f"Ttr{g}Hi", ms(v[-1]))
            O.m(f"Ttr{g}", ms(v[0]) if ms(v[0]) == ms(v[-1]) else f"{ms(v[0])} to {ms(v[-1])}")
    ttrs = [x for x in ttrs if x[2] > 0]
    fig, ax = plt.subplots(figsize=(COL1, 2.9))
    order = [a for a, _, _ in ATTACKS if any(t[0] == a for t in ttrs)]
    ys = list(range(len(order)))[::-1]
    look = {a: (ph, t) for a, ph, t in ttrs}
    desc = {a: d for a, _, d in ATTACKS}
    for y, a in zip(ys, order):
        ph, t = look[a]
        ax.plot([1e-3, t], [y, y], color=GRID, lw=0.8, zorder=1)
        ax.scatter([t], [y], s=18, color=PHCOL[ph], edgecolors=SURF, linewidths=0.6, zorder=3)
    ax.set_xscale("log")
    ax.set_yticks(ys)
    ax.set_yticklabels([a for a in order], color=INK, fontsize=6.4)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.xaxis.grid(True)
    ax.set_axisbelow(True)
    ax.set_xlabel("Median time from injection to rejection (s, log scale)")
    ax.legend(handles=[Line2D([0], [0], lw=0, marker="o", ms=4.5, color=c, mec=SURF, label=k)
                       for k, c in PHCOL.items() if any(look[a][0] == k for a in order)],
              loc="lower left", bbox_to_anchor=(0, 1.0), ncol=3, fontsize=6.4, handletextpad=0.1,
              columnspacing=0.8)
    fig.tight_layout()
    O.fig(fig, "fig_eval_ttr.pdf")
    vals = sorted(t for _, _, t in ttrs)
    O.m("TtrMin", ms(vals[0]))
    O.m("TtrMax", ms(vals[-1]))
    O.m("TtrMed", ms(med(vals)))


def tab_correct(R, O):
    lines = []
    tot_n = tot_ok = 0
    for v in VERS:
        for k in (2, 4, 10):
            c = R.ci(f"C1.1-{v}-k{k}-b1024", "winner_match")
            if c:
                tot_n += c[3]
                tot_ok += round(c[0] * c[3])
    for v in ("V1-Ideal", "V2-Ideal"):
        for k in (2, 4, 10, 20):
            c = R.ci(f"C1.1-{v}-k{k}", "winner_match")
            if c:
                tot_n += c[3]
                tot_ok += round(c[0] * c[3])
    for cfg in ("C1.1-V2-32-BKT-k10-b1024", "C1.5-V2-Ideal-BKT-k20"):
        c = R.ci(cfg, "winner_match")
        if c:
            tot_n += c[3]
            tot_ok += round(c[0] * c[3])
    O.m("CorrRuns", num(tot_n, 0) if tot_n < 1000 else f"{tot_n:,}".replace(",", "{,}"))
    O.m("CorrOk", num(tot_ok, 0) if tot_ok < 1000 else f"{tot_ok:,}".replace(",", "{,}"))
    full = sum(R.ci(f"C1.1-{v}-k{k}-b1024", "winner_match")[3] for v in VERS for k in (2, 4, 10)
               if R.ci(f"C1.1-{v}-k{k}-b1024", "winner_match"))
    O.m("CorrFull", str(full))
    rel_n = rel_ok = 0
    for m in range(1, 6):
        for metric, r in R.metrics(f"C1.3-M{m}").items():
            if metric.startswith("relation_holds"):
                rel_n += int(r["n"])
                rel_ok += round(float(r["value"]) * int(r["n"]))
    # every other honest auction of the campaign (3072-bit timing runs)
    big_n = big_ok = 0
    for (cfg, metric), r in R.sum.items():
        if metric != "winner_match" or cfg.startswith(("C1.", "E8.1", "C8.4", "C9.4")):
            continue
        big_n += int(r["n"])
        big_ok += round(float(r["value"]) * int(r["n"]))
    O.m("BigRuns", str(big_n))
    O.m("BigOk", str(big_ok))
    O.m("RelRuns", str(rel_n))
    O.m("RelOk", str(rel_ok))
    edge_n = edge_ok = 0
    for v in VERS:
        for metric, r in R.metrics(f"C1.4-{v}").items():
            if metric.startswith("edge."):
                edge_n += 1
                edge_ok += float(r["value"]) == 1.0
    O.m("EdgeCases", str(edge_n))
    O.m("EdgeOk", str(edge_ok))
    if tot_n:
        lo = wilson_lo(tot_ok, tot_n)
        O.m("CorrLo", f"{100 * lo:.2f}")


def wilson_lo(s, n, z=1.96):
    p = s / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - r) / d


def fig_robust(R, O):
    """False rejections against the timeout (C8.2) and aborts with reruns (C8.4)."""
    profs = [("C8.2-loss1", "1% loss"), ("C8.2-jitter10", "10% jitter"),
             ("C8.2-skew2s", "2 s clock skew"), ("C8.2-restart", "Party restart")]
    Ts = [0.5, 1, 2, 5, 10, 30, 60, 120]
    fig, axes = plt.subplots(1, 2, figsize=(COL2, 1.95))
    ax = axes[0]
    any_ = False
    for i, (cfg, lab) in enumerate(profs):
        pts = []
        for T in Ts:
            c = R.ci(cfg, f"frr@T={T:g}s")
            if c:
                pts.append((T, 100 * c[0]))
        if pts:
            any_ = True
            ax.plot([p[0] for p in pts], [p[1] for p in pts], color=SLOT[i], marker=MARK[i],
                    mec=SURF, mew=0.7, label=lab)
        mw = R.v(cfg, "max_wait.max_s")
        if mw is not None:
            O.m("MaxWait" + {"C8.2-loss1": "Loss", "C8.2-jitter10": "Jitter",
                             "C8.2-skew2s": "Skew", "C8.2-restart": "Restart"}[cfg], num(mw, 1))
    ax.set_xscale("log")
    ax.set_xlabel("Participant timeout $T$ (s, log scale)")
    ax.set_ylabel("Honest auctions rejected (%)")
    ax.set_ylim(-3, 103)
    style_ax(ax)
    if any_:
        ax.legend(loc="upper right", fontsize=6.4)
    letter(ax, "(a) False rejection rate, V2-32, $k=4$, 50 ms")
    ax = axes[1]
    fs = ["0", "12.5", "25"]
    pts = []
    for f in fs:
        c = R.v(f"C8.4-f{f}", "completion_time.median_s")
        rr = R.v(f"C8.4-f{f}", "reruns.mean")
        ok = R.v(f"C8.4-f{f}", "completed_after_reruns")
        if c is not None:
            pts.append((float(f), c, rr, ok))
    if pts:
        ax.bar([p[0] for p in pts], [p[1] for p in pts], width=5, color=RAMP["350"])
        for p in pts:
            ax.text(p[0], p[1] * 1.02, f"{p[1]:.0f} s\n{p[2]:.1f} reruns", ha="center", va="bottom",
                    fontsize=6.4, color=INK)
        ax.set_ylim(0, max(p[1] for p in pts) * 1.35)
        for p, nm in zip(pts, ["Zero", "Eighth", "Quarter"]):
            O.m(f"AbortT{nm}", num(p[1], 0))
            O.m(f"AbortRr{nm}", num(p[2], 1))
            O.m(f"AbortOk{nm}", num(100 * p[3], 0) if p[3] is not None else "--")
    ax.set_xticks([0, 12.5, 25])
    ax.set_xticklabels(["0%", "12.5%", "25%"])
    ax.set_xlabel("Sellers that abort in their first round")
    ax.set_ylabel("Time to a certificate (s)")
    ax.yaxis.grid(True)
    ax.set_axisbelow(True)
    letter(ax, "(b) Aborts and reruns, V2-32, $k=8$")
    fig.tight_layout(w_pad=1.2)
    O.fig(fig, "fig_eval_robust.pdf")


# ================================================================ RQ7: leakage

MSGNAME = {"offer": "Offer, $\\pi^{\\mathsf{off}}$", "admission": "Admission",
           "token": "Token, $\\pi^{\\mathsf{tok}}$", "crosskey": "Cross-key, $\\pi^{\\mathsf{xk}}$",
           "commit": "Commitment", "inproof": "$\\pi^{\\mathsf{in}}$, opening",
           "receipt": "Receipt, $\\chi$", "certificate": "Certificate"}
SENDER = {"auctioneer": "auct.", "seller": "seller", "comparator": "comp.", "buyer": "buyer"}


def tab_lengths(R, O):
    cfg = "C9.2-lengths"
    ms_ = R.metrics(cfg)
    lines = []
    for metric, r in sorted(ms_.items()):
        m = re.fullmatch(r"size\.(.+)\.mean_B", metric)
        if not m:
            continue
        name = m.group(1)
        sd = R.v(cfg, f"size.{name}.std_B")
        lo, hi = float(r["ci_lo"]), float(r["ci_hi"])
        if name.startswith("msg.control") or name.startswith("control"):
            continue
        typ, _, sender = name.replace("msg.", "").partition("/")
        label = MSGNAME.get(typ, tex_escape(typ))
        if sender:
            label += " (" + SENDER.get(sender, tex_escape(sender)) + ")"
        lines.append(f"{label} & {r['n']} & {num(float(r['value']), 0)} & {num(lo, 0)}--{num(hi, 0)} & {num(sd, 1)} \\\\")
    O.tab("tab_eval_lengths.tex", lines)
    v = R.v(cfg, "message_types_with_varying_size")
    n = R.row(cfg, "message_types_with_varying_size")
    if v is not None:
        O.m("VaryingTypes", str(int(v)))
        O.m("MsgTypes", n["n"])
    r = R.row(cfg, "transcript_bytes.mean")
    if r:
        O.m("LengthRuns", r["n"])
    t = R.v(cfg, "transcript_bytes.mean")
    sd = R.v(cfg, "transcript_bytes.std")
    if t:
        O.m("TranscriptKB", num(t / 1e3, 0))
        O.m("TranscriptSd", num(sd, 1))
    # Where does the variation come from?  Per sender, the size of each message
    # a seller sends under its own key must be constant across auctions; the
    # cross-key message is encrypted under the opponent's key, and the offer
    # carries one range-proof bit per bit of the (public) policy bounds.
    per = collections.defaultdict(set)
    for r in R.log(cfg):
        if r["kind"] != "traffic" or not r["party"].startswith("seller-"):
            continue
        ms = int(r["msgs_sent"] or 0)
        if ms and r["name"] in ("msg.token", "msg.commit", "msg.inproof"):
            per[(r["name"], r["party"])].add(int(r["bytes_sent"]) / ms)
    if per and all(len(s) == 1 for s in per.values()):
        toks = sorted({next(iter(s)) for (n, p), s in per.items() if n == "msg.token"})
        O.m("LengthVerdict",
            "Every variation traces to public data. Each party encodes its group elements at the length "
            "of its own pairing field, which differs by a few bits between key pairs (seller tokens are "
            f"either {num(toks[0], 0)} or {num(toks[-1], 0)} bytes, constant per seller over all auctions); "
            "a cross-key message is encrypted under the opponent's key, and the opponent is fixed by the "
            "public tournament outcome; and the offer carries one range-proof bit per bit of the public "
            "policy bounds, so offers grow only in the auction whose policy has larger bounds. For a fixed "
            "sender, opponent and policy every message has a constant size, so sizes reveal nothing about "
            "bids or scores. Padding group elements to a common field length would also remove the "
            "dependence on the sender's identity.")
    else:
        O.m("LengthVerdict", "\\TBD{Some message sizes vary for a fixed sender; inspect C9.2.}")


def fig_timing(R, O):
    rows = R.log("C9.3-micro")
    data = {"early_exit": ([], []), "constant_time": ([], [])}
    for r in rows:
        m = re.fullmatch(r"micro\.round_extract\.(early_exit|constant_time)", r["name"])
        if m and r["value"] not in ("", None):
            data[m.group(1)][0].append(float(r["value"]))
            data[m.group(1)][1].append(int(r["wall_ns"]) / 1e6)
    if not data["early_exit"][0]:
        return
    O.m("TimingRuns", str(len(data["early_exit"][0])))
    fig, axes = plt.subplots(1, 2, figsize=(COL2, 1.95), sharey=True)
    for ax, (mode, lab, col) in zip(axes, [("early_exit", "(a) Early-exit BSGS", SLOT[7]),
                                           ("constant_time", "(b) Constant-time BSGS", SLOT[2])]):
        x, y = data[mode]
        ax.scatter(x, y, s=6, color=col, alpha=0.55, edgecolors="none")
        mi = R.row("C9.3-micro", f"{mode}.extract_vs_v.mi_bits")
        note = ""
        if mi:
            pv = re.search(r"p=([0-9.eE+-]+)", mi["note"] or "")
            note = f"MI = {float(mi['value']):.2f} bits" + (f", p = {float(pv.group(1)):.2g}" if pv else "")
        ax.text(0.02, 0.96, note, transform=ax.transAxes, va="top", fontsize=6.8, color=INK)
        ax.set_xlabel("Extracted value $v = \\mu S + \\eta$")
        style_ax(ax)
        letter(ax, lab)
    axes[0].set_ylabel("Extraction time (ms)")
    axes[0].set_ylim(0, None)
    fig.tight_layout(w_pad=0.8)
    O.fig(fig, "fig_eval_timing.pdf")
    for mode, nm in [("early_exit", "Early"), ("constant_time", "Const")]:
        for rel, rn in [("extract_vs_v", "V"), ("extract_vs_S", "S"), ("round_step_vs_S", "Step")]:
            r = R.row("C9.3-micro", f"{mode}.{rel}.mi_bits")
            if r:
                O.m(f"Mi{nm}{rn}", num(float(r["value"]), 2))
                pv = re.search(r"p=([0-9.eE+-]+)", r["note"] or "")
                if pv:
                    O.m(f"Mip{nm}{rn}", f"{float(pv.group(1)):.2f}")
        e = R.ci("C9.3-micro", f"{mode}.extract.median_ms")
        if e:
            O.m(f"Ext{nm}", num(e[0], 1))
            O.m(f"ExtHi{nm}", num(e[2], 1))
        s = R.ci("C9.3-micro", f"{mode}.round_step.median_ms")
        if s:
            O.m(f"Step{nm}", num(s[0] / 1000, 2))
        for rel, rn in [("extract_vs_S", "S"), ("commit_offset_vs_S", "Off")]:
            r = R.row("C9.3-e2e", f"{mode}.{rel}.mi_bits")
            if r:
                O.m(f"MiEe{nm}{rn}", num(float(r["value"]), 2))
                pv = re.search(r"p=([0-9.eE+-]+)", r["note"] or "")
                if pv:
                    O.m(f"MipEe{nm}{rn}", f"{float(pv.group(1)):.2f}")
                O.m(f"MiEeN", r["n"])
    c = R.v("C9.3-micro", "constant_time.cost_ratio")
    if c:
        O.m("ConstRatio", num(c, 2))
    aucp = []
    for mode, nm in [("early_exit", "Early"), ("constant_time", "Const")]:
        for suf, sn in [("auc_public", "Pub"), ("auc_public_timing", "PubT")]:
            c = R.ci("C9.4-b1024", f"{mode}.{suf}")
            r = R.row("C9.4-b1024", f"{mode}.{suf}")
            pv = re.search(r"permutation p=([0-9.]+)", (r or {}).get("note") or "")
            if pv:
                O.m(f"AucP{nm}{sn}", f"{float(pv.group(1)):.2f}")
                aucp.append(float(pv.group(1)))
            if c:
                O.m(f"Auc{nm}{sn}", num(c[0], 2))
                O.m(f"AucLo{nm}{sn}", num(c[1], 2))
                O.m(f"AucHi{nm}{sn}", num(c[2], 2))
                O.m("AucN", str(c[3]))
    if aucp:
        O.m("AucPMin", f"{min(aucp):.2f}")


# ================================================================ RQ7: analytic leakage (restyled)

def fig_analytic(O, path):
    """Re-plot the specification-level leakage results of opera_analytic.py in the paper style."""
    if not os.path.exists(path):
        return
    with open(path) as f:
        res = json.load(f)
    rows = res["single"]
    ks = [r["k"] for r in rows]
    fig, axes = plt.subplots(1, 2, figsize=(COL2, 2.0))
    ax = axes[0]
    ax.plot(ks, [r["H_ranking"] for r in rows], color=INK2, lw=1.0, ls=(0, (3, 2)),
            label="Full ranking, $\\log_2 k!$")
    ax.plot(ks, [r["H_bracket"] for r in rows], color=TCOL["BKT"], marker="D", mec=SURF, mew=0.6,
            label="Bracket (BKT) outcomes")
    ax.plot(ks, [r["H_linear"] for r in rows], color=TCOL["LIN"], marker="s", mec=SURF, mew=0.6,
            label="Linear (LIN) outcomes")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xticks(ks)
    ax.set_xticklabels([str(k) for k in ks])
    ax.minorticks_off()
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda y, _: f"{y:g}"))
    ax.set_xlabel("Candidate domains $k$")
    ax.set_ylabel("Bits disclosed to the auctioneer")
    ax.legend(loc="upper left")
    style_ax(ax)
    letter(ax, "(a) Outcome entropy of one auction")
    ax = axes[1]
    ax.plot(ks, [100 * r["pairs_bracket"] for r in rows], color=TCOL["BKT"], marker="D", mec=SURF,
            mew=0.6, label="Bracket (BKT)")
    ax.plot(ks, [100 * r["pairs_linear"] for r in rows], color=TCOL["LIN"], marker="s", mec=SURF,
            mew=0.6, label="Linear (LIN)")
    ax.set_xscale("log")
    ax.set_xticks(ks)
    ax.set_xticklabels([str(k) for k in ks])
    ax.minorticks_off()
    ax.set_ylim(0, None)
    ax.set_xlabel("Candidate domains $k$")
    ax.set_ylabel("Seller pairs ordered (%)")
    ax.legend(loc="upper right")
    style_ax(ax)
    letter(ax, "(b) Share of the $k(k-1)/2$ pairs whose order is implied")
    fig.tight_layout(w_pad=1.2)
    O.fig(fig, "fig_leak_single.pdf")

    rep = res["repeated"]
    fig, ax = plt.subplots(figsize=(COL1, 2.0))
    m = list(range(1, len(rep["curves"]["beacon"]) + 1))
    ax.plot(m, [100 * x for x in rep["curves"]["adaptive"]], color=SLOT[7],
            label="Order chosen by a corrupted authority")
    ax.plot(m, [100 * x for x in rep["curves"]["beacon"]], color=SLOT[0],
            label="Beacon-derived order (control i)")
    ax.axvline(rep["lower_bound"], color=INK2, lw=0.8, ls=(0, (3, 2)))
    ax.text(rep["lower_bound"] * 1.1, 4, f"lower bound: {rep['lower_bound']} auctions", color=INK2,
            fontsize=6.4)
    ax.set_xscale("log")
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda y, _: f"{y:g}"))
    ax.set_xlabel(f"Auctions among the same $k={rep['k']}$ domains (log scale)")
    ax.set_ylabel("Seller pairs ordered (%)")
    ax.set_ylim(0, 101)
    ax.legend(loc="upper left", fontsize=6.4)
    style_ax(ax)
    fig.tight_layout()
    O.fig(fig, "fig_leak_repeated.pdf")

    bs = res["binsearch"]
    fig, ax = plt.subplots(figsize=(COL1, 2.0))
    for i, ((B, c), mk) in enumerate((((1000, 1), "o"), ((1000, 3), "s"), ((255, 1), "^"))):
        pts = [r for r in bs if r["B"] == B and r["attackers"] == c]
        ax.plot([r["target_rank"] for r in pts], [r["median"] for r in pts], color=SLOT[i],
                marker=mk, mec=SURF, mew=0.6,
                label=f"$B_r={B}$, {c} corrupted seller{'s' if c > 1 else ''}")
    ax.axhline(math.ceil(math.log2(1001)), color=INK2, lw=0.8, ls=(0, (3, 2)))
    ranks = sorted({r["target_rank"] for r in bs})
    ax.text(max(ranks), math.ceil(math.log2(1001)) * 0.72, "adversarial order, $B_r=1000$: 10",
            color=INK2, fontsize=6.4, ha="right")
    ax.set_yscale("log")
    ax.set_ylim(5, None)
    ax.set_xticks(ranks)
    ax.minorticks_off()
    ax.set_yticks([10, 100, 1000])
    ax.set_yticklabels(["10", "100", "1000"])
    ax.set_xlabel("Rank of the targeted honest domain (1 = best)")
    ax.set_ylabel("Auctions to recover its score")
    ax.legend(loc="lower right", bbox_to_anchor=(1.0, 0.12), fontsize=6.4)
    style_ax(ax)
    fig.tight_layout()
    O.fig(fig, "fig_binsearch.pdf")

    af = [r for r in res["affine"] if r["B"] == 1000]
    As = [r["A"] for r in af]
    fig, axes = plt.subplots(1, 2, figsize=(COL2, 2.0))
    ax = axes[0]
    ax.plot(As, [r["prior_bits"] for r in af], color=INK2, lw=1.0, ls=(0, (3, 2)),
            label="Prior entropy of $S$")
    ax.plot(As, [r["min_entropy_bits"] for r in af], color=SLOT[1], marker="s", mec=SURF, mew=0.6,
            label="Min-entropy leakage $\\mathcal{L}_\\infty$")
    ax.plot(As, [r["shannon_bits"] for r in af], color=SLOT[0], marker="o", mec=SURF, mew=0.6,
            label="Shannon leakage $I(S;v)$")
    ax.set_xscale("log", base=2)
    ax.set_xticks(As)
    ax.set_xticklabels([str(x) for x in As])
    ax.minorticks_off()
    ax.set_xlabel("Mask bound $A_{\\max}=E_{\\max}$")
    ax.set_ylabel("Bits about $S$ from one input $v$")
    ax.set_ylim(0, None)
    ax.legend(loc="lower left")
    style_ax(ax)
    letter(ax, "(a) Observing comparator, $B_r=1000$")
    ax = axes[1]
    ax.plot(As, [r["w_bits"] for r in af], color=SLOT[0], marker="o", mec=SURF, mew=0.6)
    for r in af:
        if r["A"] in (2, 8, 64):
            ax.annotate(f"{r['w_bits']}", (r["A"], r["w_bits"]), textcoords="offset points",
                        xytext=(0, 5), ha="center", color=INK, fontsize=6.6)
    ax.set_xscale("log", base=2)
    ax.set_xticks(As)
    ax.set_xticklabels([str(x) for x in As])
    ax.minorticks_off()
    ax.set_xlabel("Mask bound $A_{\\max}=E_{\\max}$")
    ax.set_ylabel("Minimum width $w$ (bits)")
    style_ax(ax)
    letter(ax, "(b) Minimum width $\\lceil\\log_2(B_{\\mathsf{aff}}+1)\\rceil$")
    fig.tight_layout(w_pad=1.2)
    O.fig(fig, "fig_affine.pdf")


# ================================================================ RQ8: SFC chains

STRATS = ["M0", "M1", "M2", "OPT", "GREEDY", "TTP", "RAND"]
SLAB = {"M0": "M0: OPERA, independent + fallback", "M1": "M1: M0 + eligibility filtering",
        "M2": "M2: OPERA, sequential conditioning", "OPT": "OPT: exact, full information",
        "GREEDY": "GREEDY: M2's rule in plaintext", "TTP": "TTP: M2's rule, trusted comparator",
        "RAND": "RAND: random feasible chain"}
LOADS = [0.25, 0.5, 0.7, 1.0, 1.25, 1.5, 2.0]


def chain(R, cfg, load, Rr, strat, metric):
    return R.ci(cfg, f"load={load:.2f}/R={Rr}/{strat}/{metric}")


# macro-safe strategy names (macros may contain letters only)
SNAME = {"M0": "Mzero", "M1": "Mone", "M2": "Mtwo", "GREEDY": "Greedy", "TTP": "Ttp",
         "OPT": "Opt", "RAND": "Rand"}


def fig_chain(R, O):
    Ls = [2, 4, 6, 8]
    cfgs = [f"C10.1-wax100-L{L}" for L in Ls]
    if not chain(R, cfgs[0], 0.7, 1, "M1", "AR"):
        return
    fig, axes = plt.subplots(1, 4, figsize=(COL2, 2.05), sharey=True)
    for ax, L, cfg in zip(axes, Ls, cfgs):
        for i, s in enumerate(STRATS):
            pts = [(ld, chain(R, cfg, ld, 1, s, "AR")) for ld in LOADS]
            pts = [(ld, c[0]) for ld, c in pts if c]
            if pts:
                ax.plot([p[0] for p in pts], [p[1] for p in pts], color=SLOT[i], marker=MARK[i],
                        ms=3.2, mec=SURF, mew=0.5, lw=1.2, label=s)
        ax.set_xlabel("Offered load")
        ax.set_xticks([0.5, 1.0, 1.5, 2.0])
        ax.set_ylim(0, 1.03)
        style_ax(ax)
        letter(ax, f"({'abcd'[Ls.index(L)]}) $L={L}$")
    axes[0].set_ylabel("Acceptance ratio")
    fig.legend(handles=[Line2D([0], [0], color=SLOT[i], marker=MARK[i], ms=3.6, mec=SURF, lw=1.2,
                               label=SLAB[s]) for i, s in enumerate(STRATS)],
               loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=4, fontsize=6.4,
               columnspacing=1.0, handlelength=1.8)
    fig.tight_layout(w_pad=0.6)
    O.fig(fig, "fig_eval_chain.pdf")
    # (second figure) decision time, rerun budget, price of privacy
    fig, axes = plt.subplots(1, 3, figsize=(COL2, 2.05))

    def line(ax, s, xs, ys):
        j = STRATS.index(s)
        pts = [(x, y) for x, y in zip(xs, ys) if y is not None]
        if pts:
            ax.plot([p[0] for p in pts], [p[1] for p in pts], color=SLOT[j], marker=MARK[j], ms=3.4,
                    mec=SURF, mew=0.5, lw=1.2, ls="--" if s == "TTP" else "-")

    def val(c):
        return c[0] if c else None
    ax = axes[0]
    for s in ("M0", "M1", "M2", "GREEDY", "TTP"):
        line(ax, s, Ls, [val(chain(R, f"C10.1-wax100-L{L}", 0.7, 1, s, "T_dec_p50_s")) for L in Ls])
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.set_xlabel("Chain length $L$")
    ax.set_ylabel("Median decision time (s)")
    ax.set_xticks(Ls)
    style_ax(ax)
    letter(ax, "(a) Decision time")
    ax = axes[1]
    for s in ("M0", "M1", "M2", "GREEDY", "TTP", "OPT"):
        line(ax, s, [0, 1, 2, 3], [val(chain(R, "C10.1-wax100-L4", 0.7, Rr, s, "AR")) for Rr in (0, 1, 2, 3)])
    ax.set_xlabel("Rerun budget $R$")
    ax.set_ylabel("Acceptance ratio")
    ax.set_xticks([0, 1, 2, 3])
    ax.set_ylim(0, 1.03)
    style_ax(ax)
    letter(ax, "(b) Reruns, $L=4$")
    ax = axes[2]
    for s in ("M0", "M1", "M2", "GREEDY", "TTP", "RAND"):
        line(ax, s, Ls, [val(chain(R, f"C10.1-wax100-L{L}", 0.7, 1, s, "PoP_pct")) for L in Ls])
    ax.set_xlabel("Chain length $L$")
    ax.set_ylabel("Utility lost to OPT (%)")
    ax.set_xticks(Ls)
    ax.set_ylim(0, 100)
    style_ax(ax)
    letter(ax, "(c) Utility lost to OPT")
    fig.legend(handles=[Line2D([0], [0], color=SLOT[STRATS.index(s)], marker=MARK[STRATS.index(s)], ms=3.6,
                               mec=SURF, lw=1.2, ls="--" if s == "TTP" else "-", label=s) for s in STRATS],
               loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=7, fontsize=6.6,
               columnspacing=1.2, handlelength=2.0)
    fig.tight_layout(w_pad=0.8)
    O.fig(fig, "fig_eval_chain_cost.pdf")
    # table at load 0.7, R = 1
    lines = []
    for topo in ("wax50", "wax100", "wax200"):
        for L in Ls:
            cfg = f"C10.1-{topo}-L{L}"
            if not chain(R, cfg, 0.7, 1, "M1", "AR"):
                continue
            cells = [topo.replace("wax", ""), str(L)]
            for s in STRATS:
                c = chain(R, cfg, 0.7, 1, s, "AR")
                cells.append(num(c[0], 3) if c else "--")
            t = chain(R, cfg, 0.7, 1, "M1", "T_dec_p50_s")
            b = chain(R, cfg, 0.7, 1, "M1", "bits")
            p = chain(R, cfg, 0.7, 1, "M1", "PoP_pct")
            cells += [num(t[0], 0) if t else "--", num(b[0], 1) if b else "--", num(p[0], 1) if p else "--"]
            lines.append(" & ".join(cells) + r" \\")
    O.tab("tab_eval_chain.tex", lines)
    for L in Ls:
        cfg = f"C10.1-wax100-L{L}"
        w = "abcdefghij"[L]
        for s in STRATS:
            c = chain(R, cfg, 0.7, 1, s, "AR")
            if c:
                O.m(f"Ar{SNAME[s]}L{w}", num(c[0], 3))
        for s in ("M0", "M1", "M2", "TTP"):
            c = chain(R, cfg, 0.7, 1, s, "T_dec_p50_s")
            if c:
                O.m(f"Tdec{SNAME[s]}L{w}", num(c[0], 0) if c[0] >= 10 else num(c[0], 1))
        for s in ("M0", "M1", "M2"):
            for met, nm in [("PoP_pct", "Pop"), ("PoP_decision_time_pct", "PopDec"),
                            ("PoP_per_function_pct", "PopFn"), ("bits", "Bits"), ("reruns", "Rr")]:
                c = chain(R, cfg, 0.7, 1, s, met)
                if c:
                    O.m(f"{nm}{SNAME[s]}L{w}", num(c[0], 1))
    cal = None
    for c in R.configs(r"C10\.1-.*-calibration"):
        cal = c
        break
    if cal:
        for met, nm in [("cost.alpha_s", "CmAlpha"), ("cost.beta_s_per_seller", "CmBeta"),
                        ("cost.gamma_rtts", "CmGamma"), ("cost.E_rtts_per_round", "CmE"),
                        ("cost.r2", "CmRsq")]:
            v = R.v(cal, met)
            if v is not None:
                O.m(nm, num(v, 3 if nm == "CmRsq" else 2))
    chain_text(R, O)
    if cal:
        # out-of-sample check: the model is fitted at k <= 8; compare with the
        # measured k = 20 auction on the LAN (RQ2)
        a, b = R.v(cal, "cost.alpha_s"), R.v(cal, "cost.beta_s_per_seller")
        g, e = R.v(cal, "cost.gamma_rtts"), R.v(cal, "cost.E_rtts_per_round")
        meas = R.v("C2.1-V2-32-k20", "T_auc.median_s")
        if None not in (a, b, g, e) and meas:
            pred = a + 20 * b + 0.0003 * (g + 19 * e)
            O.m("CmPredTwenty", num(pred, 1))
            O.m("CmMeasTwenty", num(meas, 1))
            O.m("CmErrTwenty", num(100 * (pred - meas) / meas, 1))


def chain_text(R, O):
    """Prose for RQ8, worded from the data (rankings and trends are computed,
    not assumed), at the reference point: 100 domains, load 0.7, R = 1."""
    Ls = [2, 4, 6, 8]
    cfg = lambda L: f"C10.1-wax100-L{L}"

    def g(L, s, met, load=0.7, Rr=1):
        c = chain(R, cfg(L), load, Rr, s, met)
        return c[0] if c else None
    if g(4, "M2", "AR") is None:
        return
    pct = lambda x: num(100 * x, 0) + "\\%"
    ops = ["M0", "M1", "M2"]
    ar4 = {s: g(4, s, "AR") for s in STRATS}
    rank = sorted(ops, key=lambda s: -ar4[s])
    best = rank[0]
    t = [f"At an offered load of 0.7 and $L=4$, OPT accepts {pct(ar4['OPT'])} of the requests, GREEDY "
         f"{pct(ar4['GREEDY'])} and RAND {pct(ar4['RAND'])}. Among the OPERA strategies, {rank[0]} accepts "
         f"the most ({pct(ar4[rank[0]])}), followed by {rank[1]} ({pct(ar4[rank[1]])}) and {rank[2]} "
         f"({pct(ar4[rank[2]])})."]
    drops = []
    for s in ops + ["OPT"]:
        a2, a8 = g(2, s, "AR"), g(8, s, "AR")
        if a2 is not None and a8 is not None:
            drops.append((s, a2, a8))
    falls = [d for d in drops if d[2] < d[1] - 0.02]
    if drops:
        t.append("From $L=2$ to $L=8$, the acceptance of "
                 + ", ".join(f"{s} goes from {pct(a)} to {pct(b)}" for s, a, b in drops) + ".")
        if len(falls) == len(drops):
            t.append("A longer chain needs more domains whose detours fit the latency budget and whose "
                     "resources are still free when the decision is made, so every strategy accepts fewer "
                     "long chains.")
    lo, hi = g(4, best, "AR", load=LOADS[0]), g(4, best, "AR", load=LOADS[-1])
    olo, ohi = g(4, "OPT", "AR", load=LOADS[0]), g(4, "OPT", "AR", load=LOADS[-1])
    if None not in (lo, hi, olo, ohi):
        t.append(f"Between offered loads of {LOADS[0]:g} and {LOADS[-1]:g}, the acceptance of {best} at $L=4$ "
                 f"goes from {pct(lo)} to {pct(hi)}, and that of OPT from {pct(olo)} to {pct(ohi)}.")
    O.m("ChainAcceptText", " ".join(t))

    # decision time, reruns and price of privacy
    t = []
    td = {s: g(4, s, "T_dec_p50_s") for s in ("M0", "M1", "M2", "GREEDY", "TTP")}
    if None not in td.values():
        sec = lambda x: (num(x, 0) if x >= 10 else num(x, 1)) + "~s"
        rr = {x: g(4, x, "reruns") for x in ("M0", "M1")}
        why = ""
        if None not in rr.values():
            why = (f"; in M0 every candidate bids and a request needs {num(rr['M0'], 2)} reruns on average, "
                   f"against {num(rr['M1'], 2)} in M1, whose eligibility filter also makes the auctions smaller")
        t.append(f"Figure~\\ref{{fig:eval-chain-cost}}(a) shows the median decision time per request. At $L=4$ "
                 f"it is {sec(td['M1'])} for M1 and {sec(td['M0'])} for M0, which both run their auctions in "
                 f"parallel{why}. M2, whose auctions run one after another, needs {sec(td['M2'])}, and GREEDY "
                 f"and TTP decide in {sec(td['GREEDY'])} and {sec(td['TTP'])}.")
    r0, r1, r3 = (g(4, best, "AR", Rr=x) for x in (0, 1, 3))
    if None not in (r0, r1, r3):
        t.append(f"Figure~\\ref{{fig:eval-chain-cost}}(b) shows that one rerun raises the acceptance of {best} at "
                 f"$L=4$ from {pct(r0)} to {pct(r1)}, and three reruns to {pct(r3)}; every rerun runs at least "
                 f"one more auction and discloses its outcomes.")
    pop = {s: g(4, s, "PoP_pct") for s in ("M0", "M1", "M2", "GREEDY", "TTP", "RAND")}
    if None not in pop.values():
        f1 = lambda x: num(x, 1) + "\\%"
        gap = pop["M2"] - pop["GREEDY"]
        t.append(f"Figure~\\ref{{fig:eval-chain-cost}}(c) gives the utility lost relative to OPT. At $L=4$, M0, "
                 f"M1 and M2 lose {f1(pop['M0'])}, {f1(pop['M1'])} and {f1(pop['M2'])}, GREEDY {f1(pop['GREEDY'])}, "
                 f"TTP {f1(pop['TTP'])} and RAND {f1(pop['RAND'])}. GREEDY applies the rule of M2 to plaintext "
                 f"offers, so the difference of {num(abs(gap), 1)} percentage points between M2 and GREEDY is the "
                 + ("cost of OPERA's decision time: while the sequential auctions run, other requests take "
                    "the resources of the chosen domains."
                    if gap > 1 else
                    "cost of OPERA's decision time, which is small at this load."))
        tg = pop["TTP"] - pop["GREEDY"]
        if abs(tg) <= 1:
            t.append("TTP, which differs from GREEDY only by the decision time of a trusted comparator, "
                     "loses almost the same utility as GREEDY, so the gap is due to the time of the "
                     "cryptographic auctions rather than to the selection rule.")
    b = g(4, "M1", "bits")
    if b is not None:
        t.append(f"M1 discloses {num(b, 1)} outcome bits per request at $L=4$ (Table~\\ref{{tab:eval-chain}}).")
    O.m("ChainCostText", " ".join(t))

    if None not in (ar4[best], ar4["OPT"], ar4["GREEDY"]):
        O.m("ChainSummaryText",
            f"{best} accepts {pct(ar4[best])} of the requests at $L=4$ and an offered load of 0.7, against "
            f"{pct(ar4['GREEDY'])} for GREEDY, which applies the rule of M2 to plaintext offers, and "
            f"{pct(ar4['OPT'])} for the full-information optimum")


# ================================================================ main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="campaign/out")
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    R = Runs(a.runs)
    O = Out(a.out)
    jobs = [("scaling", fig_scaling), ("params", fig_params), ("micro", tab_micro),
            ("steps", fig_steps), ("ablation", fig_ablation), ("party", fig_party),
            ("network", fig_network), ("concurrency", fig_concurrency),
            ("correct", tab_correct), ("robust", fig_robust), ("lengths", tab_lengths),
            ("timing", fig_timing), ("chain", fig_chain)]
    only = set(filter(None, a.only.split(",")))
    if not only or "analytic" in only:
        fig_analytic(O, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "generated",
                                     "analytic_results.json"))
    for name, fn in jobs:
        if only and name not in only:
            continue
        try:
            fn(R, O)
        except Exception as ex:  # report and continue: phases arrive one by one
            import traceback
            traceback.print_exc()
            print(f"!! {name}: {ex}")
    if not only or "attacks" in only:
        try:
            ttrs = tab_attacks(R, O)
            fig_ttr(R, O, ttrs)
        except Exception as ex:
            import traceback
            traceback.print_exc()
            print(f"!! attacks: {ex}")
    O.close()


if __name__ == "__main__":
    main()
