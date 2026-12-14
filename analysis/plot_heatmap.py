#!/usr/bin/env python3
"""Comparison at equal memory per flow (about 3.8 bits per flow): dirB traces at 3 MiB and dirA traces at 1 MiB.
One heatmap: rows = baselines, columns = setting x metric (ARE, AAE, WMRE) x class (small, medium, heavy); each cell is the
baseline's error divided by ours (printed), coloured on a diverging log scale centred at 1 (blue: better than ours,
red: worse; clipped at 1/10 and 10). A last row gives our absolute values.
Data: results/summary.csv (means: "dirB mean" at 3mib, "dirA mean" at 1mib_dirA).
Usage: python3 scripts/plot_heatmap.py [--out results] [--width 7.16]  -> OUT/compare_heatmap.{pdf,png}"""
import argparse
import glob
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.colors import LinearSegmentedColormap, LogNorm

BASELINES = [("cm_plain", "CM"), ("cu_plain", "CU"), ("cs_plain", "CS"),                    # classical sketches
             ("elastic", "Elastic Sketch"), ("hs_cu", "HeavySeparation"),                   # heavy / light separation
             ("swing", "Swing Filter"),                                                     # small-flow filter
             ("sieve", "SieveSketch"),                                                      # hybrid
             ("tower5", "TowerSketch"), ("bitm", "BitMatcher")]                             # variable-width counters
CAP = 4.0  # colour saturates at this many times better / worse than the column's median
GROUP_ENDS = {"cs_plain", "hs_cu", "swing", "sieve"}  # a thin grey rule below these rows separates the families
SETTINGS = [("3mib", "dirB mean", "dirB, 3 MiB"), ("1mib_dirA", "dirA mean", "dirA, 1 MiB")]  # titles get "(x bits/flow)" added
METRICS = [("are", "ARE"), ("aae", "AAE"), ("wmre", "WMRE")]
CLASSES = [("all", "All"), ("small", "S"), ("medium", "M"), ("heavy", "H")]
K = len(CLASSES)  # columns per metric
G = K * 3  # columns per setting (3 metrics)
CMAP_ABS = LinearSegmentedColormap.from_list("good_bad", ["#2e9e4f", "#a8dcb3", "#f4f4f4", "#f2aaaa", "#cc3333"])
CMAP = LinearSegmentedColormap.from_list("better_worse", ["#2f5fd0", "#9fb4f0", "#f2f2f2", "#f4a6c8", "#c8206e"])


def fmt(r):
    return f"{r:.0f}" if r >= 10 else f"{r:.1f}" if r >= 0.95 else f"{r:.2f}".lstrip("0")


def fmt_abs(v):
    return f"{v:.3f}" if v < 0.1 else f"{v:.2f}" if v < 10 else f"{v:.1f}" if v < 100 else f"{v:.0f}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--csv", default="results/summary.csv")
    ap.add_argument("--out", default="results")
    ap.add_argument("--width", type=float, default=8.0)
    ap.add_argument("--grid", action="store_true", help="with --abs: 2 x 2 layout, dirA / dirB at 3 MiB (top) and 1 MiB (bottom)")
    ap.add_argument("--abs", action="store_true", help="print absolute errors (ours as a row) and colour each column "
                    "independently, green = lowest error, red = highest (log scale within the column)")
    a = ap.parse_args()
    fs = 6
    plt.rcParams.update({"font.size": fs, "pdf.fonttype": 42, "ps.fonttype": 42})
    df = pd.read_csv(a.csv).set_index(["budget", "trace", "method", "class"])
    cols = [(b, t, m, c) for b, t, _ in SETTINGS for m, _ in METRICS for c, _ in CLASSES]
    if a.abs:
        return absolute(df, a, cols, fs)
    R = np.array([[df.loc[(b, t, k, c), m] / df.loc[(b, t, "ours", c), m] for b, t, m, c in cols] for k, _ in BASELINES])
    ours = [df.loc[(b, t, "ours", c), m] for b, t, m, c in cols]
    nr, nc = R.shape
    # x positions with gaps between metrics and a larger one between settings
    xs, x = [], 0.0
    for i in range(nc):
        if i and i % K == 0:
            x += 0.9 if i % G == 0 else 0.35
        xs.append(x); x += 1
    fig = plt.figure(figsize=(a.width, 0.16 * (nr + 1) + 0.75))
    ax = fig.add_axes([1.0 / a.width, 0.04, 1 - 1.08 / a.width, 1 - 0.75 / fig.get_figheight()])
    norm = LogNorm(vmin=0.1, vmax=10)
    for i in range(nr):
        for j in range(nc):
            r = R[i, j]
            col = CMAP(norm(np.clip(r, 0.1, 10)))
            ax.add_patch(plt.Rectangle((xs[j], nr - i), 0.96, 0.9, facecolor=col, edgecolor="none"))
            dark = abs(np.log10(np.clip(r, 0.1, 10))) > 0.6
            ax.text(xs[j] + 0.48, nr - i + 0.45, fmt(r), ha="center", va="center", fontsize=fs - 0.5, color="white" if dark else "0.15")
    for j in range(nc):  # our absolute values, bottom row
        ax.text(xs[j] + 0.48, 0.45, fmt_abs(ours[j]), ha="center", va="center", fontsize=fs - 0.8, color="0.15", fontweight="bold")
    ax.set_xlim(-0.1, xs[-1] + 1.05)
    ax.set_ylim(-0.05, nr + 1.0)
    ax.set_yticks([nr - i + 0.45 for i in range(nr)] + [0.45])
    ax.set_yticklabels([l for _, l in BASELINES] + ["Ours (absolute)"])
    ax.get_yticklabels()[-1].set_fontweight("bold")
    ax.tick_params(axis="y", length=0, pad=3)
    ax.set_xticks([xx + 0.48 for xx in xs])
    ax.set_xticklabels([c for _ in range(len(SETTINGS) * len(METRICS)) for _, c in CLASSES])
    ax.xaxis.tick_top()
    ax.tick_params(axis="x", length=0, pad=1)
    for s in ax.spines.values():
        s.set_visible(False)
    top = nr + 1.0
    for si, (_, _, slab) in enumerate(SETTINGS):  # setting and metric headers above the class letters
        x0, x1 = xs[si * G], xs[si * G + G - 1] + 0.96
        ax.text((x0 + x1) / 2, top + 1.55, slab, ha="center", va="bottom", fontsize=fs + 0.5, fontweight="bold", clip_on=False)
        for mi, (_, mlab) in enumerate(METRICS):
            m0, m1 = xs[si * G + mi * K], xs[si * G + mi * K + K - 1] + 0.96
            ax.text((m0 + m1) / 2, top + 0.75, mlab, ha="center", va="bottom", fontsize=fs, clip_on=False)
            ax.plot([m0 + 0.05, m1 - 0.05], [top + 0.7, top + 0.7], color="0.5", linewidth=0.5, clip_on=False)
    ax.axhline(0.95, color="0.6", linewidth=0.5)  # separates our absolute values
    os.makedirs(a.out, exist_ok=True)
    for ext in ("pdf", "png"):
        p = os.path.join(a.out, f"compare_heatmap.{ext}")
        fig.savefig(p, dpi=300, bbox_inches="tight", pad_inches=0.03)
        print(p)


TEAL_PINK = ["#27B9A7", "#9DE4DA", "#F8F8FC", "#FFC0C9", "#F36B80"]  # best, good, neutral, poor, worst
GRID = [[("3mib", "dirA mean", "dirA, 3 MiB"), ("3mib", "dirB mean", "dirB, 3 MiB")],
        [("1mib_dirA", "dirA mean", "dirA, 1 MiB"), ("1mib_dirB", "dirB mean", "dirB, 1 MiB")]]
HEADER = 3.5  # header height above a block's rows, in cell units


def table_row(ax, df, settings, y0, fs, cmap, xs, x_left, rows, bpf):
    """One row of the figure: the given settings side by side, rows of methods, header above; bottom at y0."""
    ink, soft, rule = "#2b2b2b", "#6b6b6b", "#3a3a3a"
    cols = [(b, t, m, c) for b, t, _ in settings for m, _ in METRICS for c, _ in CLASSES]
    V = np.array([[df.loc[(b, t, k, c), m] for b, t, m, c in cols] for k, _ in rows])
    nr, nc = V.shape
    ys = [y0 + nr - 1 - i for i in range(nr)]
    for j in range(nc):
        col = V[:, j]
        lo, hi = np.log10(max(col.min(), 1e-12)), np.log10(col.max())
        for i in range(nr):
            # colour by the ratio to the column's MEDIAN on a log scale: neutral at the median, teal when better, pink
            # when worse, saturating at CAP x either way; the median is robust, so no single extreme value (very good or
            # very bad) recolours the rest of the column
            med = max(np.median(col), 1e-12)
            t = 0.5 + 0.5 * min(1.0, max(-1.0, np.log10(max(col[i], 1e-12) / med) / np.log10(CAP)))
            ax.add_patch(plt.Rectangle((xs[j], ys[i]), 1, 1, facecolor=cmap(t), edgecolor="white", linewidth=0.4))
            best = fmt_abs(col[i]) == fmt_abs(col.min())  # lowest error in the column (ties at the printed precision too)
            ax.text(xs[j] + 0.5, ys[i] + 0.5, fmt_abs(col[i]), ha="center", va="center", fontsize=fs - 0.6, color=ink,
                    fontweight="bold" if best else "normal")
    for i, (_, lab) in enumerate(rows):  # row labels, right-aligned against the first column of values
        ax.text(xs[0] - 0.25, ys[i] + 0.5, lab, ha="right", va="center", fontsize=fs, color=ink, fontweight="bold" if i == 0 else "normal")
    top = y0 + nr
    for si, (b, t, slab) in enumerate(settings):
        x0, x1 = xs[si * G], xs[si * G + G - 1] + 1
        title = f"{slab} ({bpf[(b, t)]:.1f} bits/flow)" if bpf.get((b, t)) else slab
        ax.text((x0 + x1) / 2, top + 2.75, title, ha="center", va="center", fontsize=fs + 0.5, fontweight="bold", color=ink)
        for g in range(len(METRICS)):  # rule under the setting title, broken at the gaps between metrics
            g0, g1 = xs[si * G + g * K], xs[si * G + g * K + K - 1] + 1
            ax.plot([g0, g1], [top + 2.2, top + 2.2], color=rule, linewidth=0.5, solid_capstyle="butt")
        for mi, (_, mlab) in enumerate(METRICS):
            m0, m1 = xs[si * G + mi * K], xs[si * G + mi * K + K - 1] + 1
            ax.text((m0 + m1) / 2, top + 1.6, mlab, ha="center", va="center", fontsize=fs, color=ink, fontweight="bold")
            ax.plot([m0 + 0.1, m1 - 0.1], [top + 1.12, top + 1.12], color=rule, linewidth=0.4)
            for ci, (_, clab) in enumerate(CLASSES):
                ax.text(xs[si * G + mi * K + ci] + 0.5, top + 0.55, clab, ha="center", va="center", fontsize=fs - 0.5, color=soft)
    ax.text(xs[0] - 0.25, top + 0.55, "Method", ha="right", va="center", fontsize=fs, color=ink, fontweight="bold")
    segs = [(xs[g * K], xs[g * K + K - 1] + 1) for g in range(nc // K)]  # horizontal rules, broken at the gaps
    first = (x_left, segs[0][1])
    for y, lw in ((top, 0.6), (top - 1, 0.4), (y0, 0.9)):
        for s0, s1 in [first] + segs[1:]:
            ax.plot([s0, s1], [y, y], color=rule, linewidth=lw, solid_capstyle="butt")
    for i, (k, _) in enumerate(rows):  # thin grey rules between method families
        if k in GROUP_ENDS:
            for s0, s1 in [first] + segs[1:]:
                ax.plot([s0, s1], [ys[i], ys[i]], color="#a8a8a8", linewidth=0.45, solid_capstyle="butt", zorder=3)
    for s0, s1 in segs:  # vertical lines framing each metric group
        for xv in (s0, s1):
            ax.plot([xv, xv], [y0, top + 2.2], color=rule, linewidth=0.5, solid_capstyle="butt")
    ax.plot([x_left, x_left], [y0, top], color=rule, linewidth=0.5, solid_capstyle="butt")  # left edge, up to our row


def absolute(df, a, cols, fs):
    """Absolute errors laid out as tables (booktabs-style rules), one row of tables per entry of `grid`; each column's
    cells are coloured on their own log scale from lowest (teal) to highest (pink) error."""
    cmap = LinearSegmentedColormap.from_list("good_bad", TEAL_PINK)
    soft = "#6b6b6b"
    grid = GRID if a.grid else [SETTINGS]
    # "ours" = our design with the Bloom filter sized per direction (scripts/run_comparison.sh)
    rows = [("ours", "Our design")] + BASELINES
    nr = len(rows)
    nc = len(grid[0]) * G
    xs, x = [], 0.0
    for i in range(nc):
        if i and i % K == 0:
            x += 1.0 if i % G == 0 else 0.5
        xs.append(x); x += 1
    LW = 3.45  # width of the label column, in cell units (just fits "HeavySeparation")
    x_left, x_right = -LW, xs[-1] + 1
    bpf = {}  # bits per flow: budget / mean flows of the traces, from our runs
    for row in grid:
        for b, t, _ in row:
            pre = t.split()[0]
            fl = []
            for f in sorted(glob.glob(f"runs/{b}/ours/equinix-nyc.{pre}.*_online_summary.csv")):
                fl.append(int(pd.read_csv(f).iloc[0].flows))
            if fl:
                bpf[(b, t)] = np.mean([(3 if b == "3mib" else 1) * 2 ** 20 * 8 / f_ for f_ in fl])  # mean of the per-trace values
    block = nr + HEADER + 0.9
    H = len(grid) * block
    fig = plt.figure(figsize=(a.width, 0.15 * H + 0.5))
    ax = fig.add_axes([0.02, 0.06, 0.96, 0.9])
    for r, settings in enumerate(grid):
        table_row(ax, df, settings, (len(grid) - 1 - r) * block, fs, cmap, xs, x_left, rows, bpf)
    ax.set_xlim(x_left - 0.05, x_right + 0.05)
    ax.set_ylim(-2.2, H - 0.9 + 0.1)
    ax.axis("off")
    n, kw, kh = 80, 9.0, 0.6  # colour key: centred under the tables, with some space above it
    kx0 = (x_left + x_right) / 2 - kw / 2
    ky = -2.0
    for q in range(n):
        ax.add_patch(plt.Rectangle((kx0 + kw * q / n, ky), kw / n * 1.02, kh, facecolor=cmap(q / (n - 1)), edgecolor="none"))
    ax.text(kx0 - 0.3, ky + kh / 2, f"{CAP:g}\u00d7 lower error than the column median", ha="right", va="center", fontsize=fs, color=soft)
    ax.text(kx0 + kw + 0.3, ky + kh / 2, f"{CAP:g}\u00d7 higher", ha="left", va="center", fontsize=fs, color=soft)
    for r_, lab_ in ((1.0, "median"),):  # mid tick
        xx = kx0 + kw / 2
        ax.plot([xx, xx], [ky - 0.12, ky], color=soft, linewidth=0.5)
        ax.text(xx, ky - 0.2, lab_, ha="center", va="top", fontsize=fs - 1, color=soft)
    os.makedirs(a.out, exist_ok=True)
    for ext in ("pdf", "png"):
        p = os.path.join(a.out, f"compare_heatmap_abs{'_grid' if a.grid else ''}.{ext}")
        fig.savefig(p, dpi=300, bbox_inches="tight", pad_inches=0.03)
        print(p)


if __name__ == "__main__":
    main()
