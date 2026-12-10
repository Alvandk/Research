"""Pre-specified robustness checks and exploratory analyses (never confirmatory).

Usage   python3 -m analysis.secondary
Output  data/analysis/robustness.json, data/analysis/exploratory.json, data/analysis/descriptives.csv
"""
import itertools
import json

import numpy as np
import pandas as pd

from analysis.build_dataset import EMAIL, EXPO, IND, WEB, pwi
from analysis.confirmatory import h1, h3
from analysis.stats import COVARIATES, ame_contrast, frac_logit, holm, prep_covariates, wilson
from common import CFG, DATA

A = DATA / "analysis"
SMALL = ["small_defense", "small_dental", "small_medical", "other_small"]


def _recompute(t0, cols, min_obs):
    d = t0.copy()
    d["pwi"] = pwi(d, cols, min_obs)
    return d


def robustness(t0):
    out = {}
    for name, cols in (("drop_email", WEB + EXPO), ("drop_web", EMAIL + EXPO), ("drop_exposure", EMAIL + WEB)):
        d = _recompute(t0, cols, int(np.ceil(len(cols) * 0.75)))
        out[name] = {"H1": h1(d), "H3": h3(d)["H3"]}
    d = t0[t0["no_attributable_ip"] != 1]
    out["exclude_no_attributable_ip"] = {"H1": h1(d), "H3": h3(d)["H3"]}
    for r in CFG["military"]["sensitivity_radii_miles"]:
        cfg = CFG["military"].copy()
        CFG["military"]["primary_radius_miles"] = r
        CFG["military"]["buffer_outer_miles"] = max(cfg["buffer_outer_miles"], r)
        try:
            out[f"radius_{r}mi"] = h3(t0)["H3"]
        finally:
            CFG["military"].update(cfg)
    if "award_small_share" in t0:
        d = t0.copy()
        share = pd.to_numeric(d["award_small_share"], errors="coerce")
        isdef = d["stratum"].isin(["small_defense", "large_defense"])
        d.loc[isdef & share.notna(), "stratum"] = np.where(share[isdef & share.notna()] >= 0.5, "small_defense", "large_defense")
        d = d[~isdef | share.notna()]
        out["defense_size_from_award_determinations"] = h1(d)["H1a"]
    if "large_healthcare" in t0["stratum"].values:
        d = t0[~((t0["stratum"] == "large_healthcare") & (t0.get("taxonomy", "") != "hospital"))]
        out["large_healthcare_hospitals_only"] = h1(d)
    if (A / "matched_sets.csv").exists() and "agreed" in pd.read_csv(DATA / "link" / "linked_breaches.csv", nrows=1).columns:
        from analysis import confirmatory as C
        m = pd.read_csv(A / "matched_sets.csv", dtype={"frame_id": str})
        links = pd.read_csv(DATA / "link" / "linked_breaches.csv", dtype={"frame_id": str})
        agreed = set(links.loc[links["agreed"].astype(str) == "True", "frame_id"])
        keep = m.loc[(m["case"] == 1) & m["frame_id"].isin(agreed), "set_id"]
        if len(keep):
            orig = A / "matched_sets.csv"
            backup = m.copy()
            m[m["set_id"].isin(keep)].to_csv(orig, index=False)
            try:
                out["H2_agreed_links_only"] = C.h2()["H2"]
            finally:
                backup.to_csv(orig, index=False)
    return out


def exploratory(t0):
    out = {}
    d = prep_covariates(t0[(t0["sample_part"] == "main") & t0["pwi"].notna()])
    res, di = frac_logit(f"pwi ~ C(stratum) + {COVARIATES}", d)
    pairs = {}
    for a, b in itertools.combinations([s for s in SMALL if s in d["stratum"].values], 2):
        sub = d[d["stratum"].isin([a, b])]
        est, se = ame_contrast(res, di, sub, "stratum", a, b)
        from scipy import stats
        pairs[f"{a} - {b}"] = {"diff": est, "se": se, "p_two_sided": float(2 * (1 - stats.norm.cdf(abs(est / se))))}
    adj = holm({k: v["p_two_sided"] for k, v in pairs.items()})
    zc = __import__("scipy").stats.norm.ppf(1 - 0.05 / (2 * max(len(pairs), 1)))
    for k in pairs:
        pairs[k].update(p_holm=float(adj[k]), ci_low=pairs[k]["diff"] - zc * pairs[k]["se"], ci_high=pairs[k]["diff"] + zc * pairs[k]["se"])
    out["pairwise_small_strata"] = pairs
    big = t0[t0["stratum"] == "large_defense"]
    if len(big):
        out["large_defense_dmarc_2026"] = {"n": int(big["dmarc_missing"].notna().sum()),
                                           "dmarc_record_share": float(1 - big["dmarc_missing"].mean()),
                                           "dmarc_enforcing_share": float(1 - big["dmarc_none"].mean())}
    coding = DATA / "link" / "coding_c1.csv"
    if coding.exists():
        c = pd.read_csv(coding, dtype=str)
        links = pd.read_csv(DATA / "link" / "linked_breaches.csv", dtype=str)
        c = c.merge(links[["breach_id", "frame_id"]], on="breach_id").merge(t0[["frame_id", "stratum", "miles_to_base"]], on="frame_id")
        c = c[c["stratum"].isin(["small_dental", "small_medical"])]
        c["near"] = pd.to_numeric(c["miles_to_base"], errors="coerce") <= CFG["military"]["primary_radius_miles"]
        tab = {}
        for col in [x for x in c.columns if x.startswith("dt_") and not x.endswith("_suggested")]:
            for grp, g in c.groupby("near"):
                k, n = int(pd.to_numeric(g[col], errors="coerce").fillna(0).sum()), int(len(g))
                p, lo, hi = wilson(k, n)
                tab[f"{col}|{'near_base' if grp else 'elsewhere'}"] = {"k": k, "n": n, "share": p, "ci_low": lo, "ci_high": hi}
        out["notice_data_types"] = tab
    return out


def descriptives(t0):
    rows = []
    d = t0[t0["sample_part"] == "main"]
    for st, g in d.groupby("stratum"):
        r = {"stratum": st, "n": len(g), "pwi_mean": g["pwi"].mean(), "pwi_sd": g["pwi"].std(),
             "no_attributable_ip_share": g["no_attributable_ip"].mean(), "dkim_found_share": g["dkim_found"].mean(),
             "vpn_exposed_share": g["vpn_exposed"].mean()}
        for c in IND:
            r[c] = g[c].mean()
        r["sub_email"], r["sub_web"], r["sub_expo"] = g["sub_email"].mean(), g["sub_web"].mean(), g["sub_expo"].mean()
        rows.append(r)
    pd.DataFrame(rows).to_csv(A / "descriptives.csv", index=False)


def main():
    t0 = pd.read_csv(A / "t0.csv", dtype={"frame_id": str, "state": str})
    t0["sample_part"] = t0["sample_part"].fillna("main")
    descriptives(t0)
    (A / "robustness.json").write_text(json.dumps(robustness(t0), indent=2, default=float))
    (A / "exploratory.json").write_text(json.dumps(exploratory(t0), indent=2, default=float))


if __name__ == "__main__":
    main()
