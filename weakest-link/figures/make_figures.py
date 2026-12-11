"""Manuscript figures (PDF for submission, PNG for review). Aggregates only; no organization is identifiable.

Usage   python3 -m figures.make_figures OUT_DIR
"""
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from analysis.report import LABEL, ORDER  # noqa: E402
from common import CFG, DATA  # noqa: E402

A = DATA / "analysis"
BLUE, ORANGE, INK, MUTED, GRID = "#257de0", "#f47230", "#1f1f1f", "#6b6b6b", "#e6e6e6"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": MUTED, "axes.labelcolor": INK,
                     "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True})


def save(fig, out, name):
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight")
    fig.savefig(out / f"{name}.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def fig_pwi_by_stratum(t0, out):
    d = t0[(t0["sample_part"] == "main") & t0["pwi"].notna()]
    rows = []
    for s in ORDER:
        g = d.loc[d["stratum"] == s, "pwi"]
        if len(g) >= CFG["study"]["min_cell"]:
            se = g.std(ddof=1) / np.sqrt(len(g))
            rows.append((s, g.mean(), g.mean() - 1.96 * se, g.mean() + 1.96 * se, len(g)))
    r = pd.DataFrame(rows, columns=["s", "m", "lo", "hi", "n"]).sort_values("m")
    fig, ax = plt.subplots(figsize=(5.2, 2.8))
    y = np.arange(len(r))
    col = [ORANGE if s.startswith("large") else BLUE for s in r["s"]]
    ax.hlines(y, r["lo"], r["hi"], color=col, lw=2)
    ax.scatter(r["m"], y, s=36, color=col, zorder=3, edgecolor="white", linewidth=1)
    ax.set_yticks(y, [f"{LABEL[s]} (n={n:,})" for s, n in zip(r["s"], r["n"])])
    ax.set_xlabel("Mean Posture Weakness Index (0 = no weaknesses, 1 = all 12)")
    ax.grid(axis="y", visible=False)
    ax.scatter([], [], color=BLUE, label="Small organizations")
    ax.scatter([], [], color=ORANGE, label="Large organizations")
    ax.legend(frameon=False, loc="lower right", fontsize=8)
    ax.set_title("Mean PWI by stratum, with 95% confidence intervals", loc="left", fontsize=9.5, color=INK)
    save(fig, out, "fig1_pwi_by_stratum")


def fig_subscores(t0, out):
    d = t0[(t0["sample_part"] == "main")]
    subs = [("sub_email", "Email (1-4)"), ("sub_web", "Web/TLS (5-8)"), ("sub_expo", "Exposure (9-12)")]
    strata = [s for s in ORDER if (d["stratum"] == s).sum() >= CFG["study"]["min_cell"]]
    fig, axes = plt.subplots(1, 3, figsize=(7.2, 2.9), sharey=True, sharex=True)
    top = max(d.loc[d["stratum"].isin(strata), [c for c, _ in subs]].groupby(d["stratum"]).mean().max().max() * 1.15, 0.05)
    for ax, (col, lab) in zip(axes, subs):
        m = [d.loc[d["stratum"] == s, col].mean() for s in strata]
        y = np.arange(len(strata))
        c = [ORANGE if s.startswith("large") else BLUE for s in strata]
        ax.hlines(y, 0, m, color=c, lw=2)
        ax.scatter(m, y, s=30, color=c, zorder=3, edgecolor="white", linewidth=1)
        ax.set_title(lab, fontsize=9, color=INK, loc="left")
        ax.set_xlim(0, top)
        ax.grid(axis="y", visible=False)
    axes[0].set_yticks(np.arange(len(strata)), [LABEL[s] for s in strata])
    axes[0].invert_yaxis()
    fig.supxlabel("Mean share of indicators in the group showing a weakness", fontsize=8.5, color=INK)
    fig.tight_layout()
    save(fig, out, "fig2_subscores")


def fig_effects(c, out):
    hs = [k for k in ("H1a", "H1b", "H1c", "H3") if k in c]
    labels = {"H1a": "H1a  Small vs large defense", "H1b": "H1b  Small dental vs large healthcare",
              "H1c": "H1c  Small medical vs large healthcare", "H3": "H3  Near-base vs other small practices"}
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.6), gridspec_kw={"width_ratios": [2.2, 1]})
    ax = axes[0]
    y = np.arange(len(hs))[::-1]
    for yi, k in zip(y, hs):
        h = c[k]
        ax.hlines(yi, h["ci_low"], h["ci_high"], color=BLUE, lw=2)
        ax.scatter(h["adj_diff"], yi, color=BLUE, s=34, zorder=3, edgecolor="white", linewidth=1)
    if "H3" in c:
        yi = y[hs.index("H3")]
        ax.axvspan(-c["H3"]["bound"], c["H3"]["bound"], ymin=0, ymax=1 / len(hs), color=GRID, zorder=0)
        ax.text(c["H3"]["bound"], yi + 0.32, " ±0.2 SD bound", fontsize=7, color=MUTED, ha="left", va="center")
    ax.axvline(0, color=MUTED, lw=0.8)
    ax.set_yticks(y, [labels[k] for k in hs])
    ax.set_xlabel("Adjusted difference in PWI (95% CI)")
    ax.grid(axis="y", visible=False)
    ax2 = axes[1]
    if "H2" in c:
        h = c["H2"]
        ax2.hlines(0, h["ci_low"], h["ci_high"], color=BLUE, lw=2)
        ax2.scatter(h["or_per_sd"], 0, color=BLUE, s=34, zorder=3, edgecolor="white", linewidth=1)
        ax2.axvline(1, color=MUTED, lw=0.8)
        lo = min(0.8, h["ci_low"] * 0.9)
        ax2.set_xlim(lo, max(1.25, h["ci_high"] * 1.1))
        ax2.spines["left"].set_visible(False)
        ax2.set_yticks([0], ["H2  Historical PWI\nand breach"])
        ax2.set_xlabel("Odds ratio per SD (95% CI)")
        ax2.set_ylim(-1, 1)
        ax2.grid(axis="y", visible=False)
    else:
        ax2.axis("off")
    fig.suptitle("Confirmatory estimates", x=0.02, ha="left", fontsize=9.5, color=INK)
    fig.tight_layout()
    save(fig, out, "fig3_confirmatory_estimates")


def fig_distance(t0, out):
    d = t0[t0["stratum"].isin(["small_dental", "small_medical"]) & t0["pwi"].notna() & t0["miles_to_base"].notna()]
    edges = [0, 5, 10, 25, 50, 100, np.inf]
    d = d.assign(bin=pd.cut(d["miles_to_base"], edges, right=True, include_lowest=True))
    g = d.groupby("bin", observed=True)["pwi"].agg(["mean", "std", "size"])
    g = g[g["size"] >= CFG["study"]["min_cell"]]
    lab = {0: "0-5", 1: "5-10", 2: "10-25", 3: "25-50", 4: "50-100", 5: "100+"}
    x = np.arange(len(g))
    se = g["std"] / np.sqrt(g["size"])
    fig, ax = plt.subplots(figsize=(5.2, 2.6))
    ax.vlines(x, g["mean"] - 1.96 * se, g["mean"] + 1.96 * se, color=BLUE, lw=2)
    ax.scatter(x, g["mean"], color=BLUE, s=34, zorder=3, edgecolor="white", linewidth=1)
    cats = list(g.index)
    ax.set_xticks(x, [lab[edges.index(c.left) if c.left in edges else 0] for c in cats])
    buf = [i for i, cc in enumerate(cats) if cc.left == 10]
    if buf:
        ax.axvspan(buf[0] - 0.4, buf[0] + 0.4, color=GRID, zorder=0)
        ax.text(buf[0], ax.get_ylim()[1], "buffer, excluded\nfrom H3", fontsize=7, color=MUTED, ha="center", va="top")
    ax.set_xlabel("Distance from practice to nearest DoD installation boundary (miles)")
    ax.set_ylabel("Mean PWI")
    ax.grid(axis="x", visible=False)
    ax.set_title("Small dental and medical practices: mean PWI by distance (95% CI)", loc="left", fontsize=9.5, color=INK)
    save(fig, out, "fig4_pwi_by_distance")


def fig_notice_types(exp, out):
    nd = exp.get("notice_data_types")
    if not nd:
        return
    df = pd.DataFrame(nd).T
    df["type"] = [k.split("|")[0] for k in df.index]
    df["grp"] = [k.split("|")[1] for k in df.index]
    df = df[df["n"].astype(float) >= CFG["study"]["min_cell"]]
    if df.empty:
        return
    names = {"dt_ssn": "SSN", "dt_health": "Health/medical", "dt_insurance_id": "Insurance/member ID",
             "dt_financial": "Financial account", "dt_license_passport": "License/passport", "dt_military_id": "Military/DoD ID"}
    types = [t for t in names if t in set(df["type"])]
    fig, ax = plt.subplots(figsize=(5.2, 2.8))
    y = np.arange(len(types))
    for off, grp, colr, lab in ((-0.15, "near_base", BLUE, "Within 10 mi of installation"), (0.15, "elsewhere", ORANGE, "Elsewhere")):
        sub = df[df["grp"] == grp].set_index("type").reindex(types)
        ax.hlines(y + off, sub["ci_low"].astype(float), sub["ci_high"].astype(float), color=colr, lw=2)
        ax.scatter(sub["share"].astype(float), y + off, color=colr, s=28, zorder=3, edgecolor="white", linewidth=1, label=lab)
    ax.set_yticks(y, [names[t] for t in types])
    ax.invert_yaxis()
    ax.set_xlim(0, 1)
    ax.set_xlabel("Share of breach notices listing the data type (Wilson 95% CI)")
    ax.grid(axis="y", visible=False)
    ax.legend(frameon=False, fontsize=8, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2)
    ax.set_title("Data types in California AG notices from breached small practices", loc="left", fontsize=9.5, color=INK, pad=22)
    save(fig, out, "fig5_notice_data_types")


def main(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = pd.read_csv(A / "t0.csv", dtype={"frame_id": str})
    t0["sample_part"] = t0["sample_part"].fillna("main")
    c = json.loads((A / "confirmatory.json").read_text())
    exp = json.loads((A / "exploratory.json").read_text()) if (A / "exploratory.json").exists() else {}
    fig_pwi_by_stratum(t0, out)
    fig_subscores(t0, out)
    fig_effects(c, out)
    fig_distance(t0, out)
    fig_notice_types(exp, out)
    print("figures written to", out)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
