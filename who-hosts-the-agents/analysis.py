#!/usr/bin/env python3
"""
Who Hosts the Agents? -- analysis pipeline.

Inputs (CSV):
  hosts.csv     one row per host per snapshot:
                snapshot_date (YYYY-MM-DD), ip, asn, host_country (ISO-2),
                framework, deployment_key, ai_gateway (0/1)
  owners.csv    one row per ASN after ownership tracing:
                asn, provider, parent, parent_country (ISO-2)
  baseline.csv  one row per ASN: asn, web_hosts  (baseline weight: announced IPv4 addresses from collect.py)

Outputs (to out_dir): aggregate tables and figures only. No IP addresses are written.

Usage:
  python3 analysis.py hosts.csv owners.csv baseline.csv out_dir [--framework FBI] [--origin reported|discovered]
"""
import argparse
import math
import os

import numpy as np
import pandas as pd
from scipy import stats

ALLIED = {
    "US", "CA", "GB", "AU", "NZ", "JP", "KR",
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU",
    "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
}
CLASSES = ["Allied", "China", "Russia", "Iran", "Other"]
COLORS = {"Allied": "#257de0", "China": "#f47230", "Russia": "#00b894",
          "Iran": "#f2a600", "Other": "#ee7fac"}


def jclass(cc):
    cc = cc.upper() if isinstance(cc, str) else ""
    if cc in ALLIED:
        return "Allied"
    if cc in ("CN", "HK"):
        return "China"
    if cc == "RU":
        return "Russia"
    if cc == "IR":
        return "Iran"
    return "Other"


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (c - h, c + h)


def share_table(df, col, unit):
    counts = df.groupby(col)[unit].nunique().reindex(CLASSES, fill_value=0)
    n = counts.sum()
    rows = []
    for k, v in counts.items():
        lo, hi = wilson(v, n)
        rows.append({col: k, unit + "_count": int(v), "share": v / n if n else np.nan,
                     "ci_low": lo, "ci_high": hi})
    return pd.DataFrame(rows)


def kaplan_meier(durations, observed):
    t = np.asarray(durations, float)
    e = np.asarray(observed, int)
    times = np.sort(np.unique(t[e == 1]))
    s, out = 1.0, [(0.0, 1.0)]
    for ti in times:
        at_risk = (t >= ti).sum()
        d = ((t == ti) & (e == 1)).sum()
        if at_risk:
            s *= 1 - d / at_risk
        out.append((ti, s))
    return out


def km_median(curve):
    for t, s in curve:
        if s <= 0.5:
            return t
    return float("nan")


def logrank(groups):
    """Multi-group log-rank test. groups: dict name -> (durations, observed)."""
    names = list(groups)
    all_t = np.concatenate([np.asarray(groups[g][0], float) for g in names])
    all_e = np.concatenate([np.asarray(groups[g][1], int) for g in names])
    times = np.sort(np.unique(all_t[all_e == 1]))
    k = len(names)
    O = np.zeros(k)
    E = np.zeros(k)
    V = np.zeros((k, k))
    for ti in times:
        n_i = np.array([(np.asarray(groups[g][0]) >= ti).sum() for g in names], float)
        d_i = np.array([((np.asarray(groups[g][0]) == ti) & (np.asarray(groups[g][1]) == 1)).sum()
                        for g in names], float)
        n, d = n_i.sum(), d_i.sum()
        if n < 2:
            continue
        O += d_i
        E += d * n_i / n
        f = d * (n - d) / (n - 1) if n > 1 else 0
        for a in range(k):
            for b in range(k):
                V[a, b] += f * (n_i[a] / n) * ((a == b) - n_i[b] / n)
    diff = (O - E)[:-1]
    Vr = V[:-1, :-1]
    chi2 = float(diff @ np.linalg.pinv(Vr) @ diff)
    df = k - 1
    return chi2, df, float(stats.chi2.sf(chi2, df))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts")
    ap.add_argument("owners")
    ap.add_argument("baseline")
    ap.add_argument("out_dir")
    ap.add_argument("--framework", default=None, help="restrict to one source value, e.g. FBI")
    ap.add_argument("--include-unexposed", action="store_true",
                    help="keep IPs with no open ports (ownership of all reported infrastructure)")
    ap.add_argument("--origin", choices=["reported", "discovered"], default=None,
                    help="restrict to reported IOCs or to hosts found by discover.py")
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)

    hosts = pd.read_csv(a.hosts, dtype={"asn": str, "ip": str})
    owners = pd.read_csv(a.owners, dtype={"asn": str})
    base = pd.read_csv(a.baseline, dtype={"asn": str})
    hosts["origin"] = np.where(hosts["framework"].astype(str).str.startswith("disc-"), "discovered", "reported")
    if a.framework:
        hosts = hosts[hosts["framework"] == a.framework]
    if a.origin:
        hosts = hosts[hosts["origin"] == a.origin]

    hosts["snapshot_date"] = pd.to_datetime(hosts["snapshot_date"])
    all_snaps = sorted(hosts["snapshot_date"].unique())
    if "exposed" in hosts.columns and not a.include_unexposed:   # collect.py writes every seed IP every week
        hosts = hosts[hosts["exposed"] == 1]
    df = hosts.merge(owners, on="asn", how="left")
    unresolved = df["parent_country"].isna().mean()
    df["parent_class"] = df["parent_country"].map(jclass)
    df["location_class"] = df["host_country"].map(jclass)

    snaps = all_snaps
    last = snaps[-1]

    # Per-host record (first snapshot attributes)
    per_host = (df.sort_values("snapshot_date")
                  .groupby("ip")
                  .agg(first_seen=("snapshot_date", "min"), last_seen=("snapshot_date", "max"),
                       provider=("provider", "first"), parent=("parent", "first"),
                       parent_class=("parent_class", "first"),
                       location_class=("location_class", "first"),
                       deployment_key=("deployment_key", "first"),
                       ai_gateway=("ai_gateway", "max"),
                       origin=("origin", "first"))
                  .reset_index())
    per_host["days_exposed"] = (per_host["last_seen"] - per_host["first_seen"]).dt.days + 1
    per_host["removed"] = (per_host["last_seen"] < last).astype(int)  # 0 = censored

    # RQ1: shares by parent jurisdiction, by host and by deployment
    t1h = share_table(per_host, "parent_class", "ip")
    t1d = share_table(per_host, "parent_class", "deployment_key")
    t1h.to_csv(os.path.join(a.out_dir, "table1_hosts_by_parent_class.csv"), index=False)
    t1d.to_csv(os.path.join(a.out_dir, "table1_deployments_by_parent_class.csv"), index=False)

    # Table 2 + H1: top providers and concentration
    prov = per_host.groupby(["provider", "parent", "parent_class"])["ip"].nunique() \
                   .sort_values(ascending=False).reset_index(name="hosts")
    prov["share"] = prov["hosts"] / prov["hosts"].sum()
    prov.head(10).to_csv(os.path.join(a.out_dir, "table2_top10_providers.csv"), index=False)
    top10 = prov["share"].head(10).sum()
    hhi = float((prov["share"] ** 2).sum() * 10000)

    # Table 3 / RQ2: allied territory by parent jurisdiction
    allied_loc = per_host[per_host["location_class"] == "Allied"]
    t3 = share_table(allied_loc, "parent_class", "ip")
    t3.to_csv(os.path.join(a.out_dir, "table3_allied_territory_by_parent.csv"), index=False)

    # H2: attack-console share vs baseline web-hosting share
    base = base.merge(owners, on="asn", how="left")
    base["parent_class"] = base["parent_country"].map(jclass)
    bshare = base.groupby("parent_class")["web_hosts"].sum().reindex(CLASSES, fill_value=0)
    ashare = per_host.groupby("parent_class")["ip"].nunique().reindex(CLASSES, fill_value=0)
    exp = bshare / bshare.sum() * ashare.sum()
    mask = exp > 0
    chi2_h2, p_h2 = stats.chisquare(ashare[mask], exp[mask])
    h2 = pd.DataFrame({"parent_class": CLASSES,
                       "attack_share": (ashare / ashare.sum()).values,
                       "baseline_share": (bshare / bshare.sum()).values})
    h2["ratio"] = h2["attack_share"] / h2["baseline_share"]
    h2.to_csv(os.path.join(a.out_dir, "h2_overrepresentation.csv"), index=False)

    # RQ3 / H3: survival by parent jurisdiction
    groups, km, rows = {}, {}, []
    for c in CLASSES:
        g = per_host[per_host["parent_class"] == c]
        if len(g) == 0:
            continue
        groups[c] = (g["days_exposed"].values, g["removed"].values)
        km[c] = kaplan_meier(*groups[c])
        rows.append({"parent_class": c, "hosts": len(g), "median_days": km_median(km[c])})
    pd.DataFrame(rows).to_csv(os.path.join(a.out_dir, "h3_exposure_medians.csv"), index=False)
    chi2_h3, df_h3, p_h3 = logrank(groups) if len(groups) > 1 else (np.nan, 0, np.nan)

    # Table 5: reported vs discovered hosts (selection-bias check)
    t5 = pd.crosstab(per_host["parent_class"], per_host["origin"]).reindex(CLASSES, fill_value=0)
    for col in ("reported", "discovered"):
        if col not in t5.columns:
            t5[col] = 0
    t5 = t5[["reported", "discovered"]]
    t5_share = t5 / t5.sum().replace(0, np.nan)
    keep = t5.sum(axis=1) > 0
    if t5["discovered"].sum() > 0 and t5["reported"].sum() > 0 and keep.sum() > 1:
        chi2_t5, p_t5, dof_t5, _ = stats.chi2_contingency(t5[keep])
    else:
        chi2_t5, p_t5, dof_t5 = np.nan, np.nan, 0
    out5 = t5.add_suffix("_hosts").join(t5_share.add_suffix("_share")).reset_index()
    out5.to_csv(os.path.join(a.out_dir, "table5_reported_vs_discovered.csv"), index=False)

    # Table 4 / RQ4: AI gateway co-location
    t4 = per_host.groupby("parent_class")["ai_gateway"].agg(["sum", "count"]).reindex(CLASSES)
    t4["share"] = t4["sum"] / t4["count"]
    t4.reset_index().to_csv(os.path.join(a.out_dir, "table4_ai_gateway_colocation.csv"), index=False)

    # Figures
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(CLASSES))
    ax.bar(x - 0.2, h2["baseline_share"], 0.38, color="#c9c9c9", label="Baseline (share of announced IPv4 space)",
           edgecolor="white", linewidth=2)
    ax.bar(x + 0.2, h2["attack_share"], 0.38, color=[COLORS[c] for c in CLASSES],
           label="Agentic attack consoles (colored by jurisdiction)", edgecolor="white", linewidth=2)
    ax.set_xticks(x, CLASSES)
    ax.set_ylabel("Share of hosts")
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", color="#e5e5e5")
    ax.set_axisbelow(True)
    ax.legend(frameon=False)
    ax.set_title("Figure 1. Attack-console share vs. hosting baseline, by parent jurisdiction",
                 loc="left", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(a.out_dir, "figure1_overrepresentation.png"), dpi=300)

    fig, ax = plt.subplots(figsize=(7, 4))
    ends = []
    for c, curve in km.items():
        t, s = zip(*curve)
        ax.step(t, s, where="post", color=COLORS[c], linewidth=2)
        ends.append([s[-1], t[-1], c])
    # spread end labels so they never overlap (min gap 0.06 on the y axis)
    ends.sort()
    xmax = max(e[1] for e in ends)
    for i in range(1, len(ends)):
        ends[i][0] = max(ends[i][0], ends[i - 1][0] + 0.06)
    for y, _, c in ends:
        ax.plot([xmax * 1.01, xmax * 1.035], [y, y], color=COLORS[c], linewidth=3,
                solid_capstyle="round", clip_on=False)
        ax.annotate(c, (xmax * 1.035, y), xytext=(4, 0), textcoords="offset points",
                    color="#191919", fontsize=9, va="center")
    ax.set_xlim(right=xmax * 1.15)
    ax.set_xlabel("Days exposed")
    ax.set_ylabel("Share of hosts still exposed")
    ax.set_ylim(0, 1.02)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(color="#e5e5e5")
    ax.set_title("Figure 2. Exposure duration by parent jurisdiction (Kaplan-Meier)",
                 loc="left", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(a.out_dir, "figure2_exposure_survival.png"), dpi=300)

    with open(os.path.join(a.out_dir, "summary.txt"), "w") as f:
        f.write(f"snapshots: {len(snaps)} ({pd.Timestamp(snaps[0]).date()} to {pd.Timestamp(last).date()})\n")
        f.write(f"hosts: {per_host['ip'].nunique()}  deployments: {per_host['deployment_key'].nunique()}\n")
        f.write(f"unresolved ownership share: {unresolved:.3f}\n")
        f.write(f"H1 top-10 provider share: {top10:.3f}  HHI: {hhi:.0f}\n")
        f.write(f"H2 chi-square: {chi2_h2:.2f}  p: {p_h2:.4g}\n")
        f.write(f"H3 log-rank chi-square: {chi2_h3:.2f}  df: {df_h3}  p: {p_h3:.4g}\n")
        f.write(f"hosts by origin: {per_host['origin'].value_counts().to_dict()}\n")
        f.write(f"reported vs discovered parent mix chi-square: {chi2_t5:.2f}  df: {dof_t5}  p: {p_t5:.4g}\n")
    print(open(os.path.join(a.out_dir, "summary.txt")).read())


if __name__ == "__main__":
    main()
