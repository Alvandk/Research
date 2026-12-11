"""Confirmatory tests exactly as registered: H1a-H1c, H2, H3 (Holm family) and H2-P (replication).

Usage
  python3 -m analysis.confirmatory retro            # H1a-c, H2, H3 -> data/analysis/confirmatory.json
  python3 -m analysis.confirmatory prospective T0   # H2-P after the 12-month window closes
"""
import json
import sys

import numpy as np
import pandas as pd
from scipy import stats

from analysis.build_dataset import HIST
from analysis.stats import (COVARIATES, ame_contrast, auc, firth_logit, frac_logit, holm, one_sided_p,
                            pooled_sd, prep_covariates)
from common import CFG, DATA

A = DATA / "analysis"
Z95 = stats.norm.ppf(0.975)


def h1(t0):
    d = prep_covariates(t0[(t0["sample_part"] == "main") & t0["pwi"].notna()])
    res, di = frac_logit(f"pwi ~ C(stratum) + {COVARIATES}", d)
    out = {}
    for hid, small, large in (("H1a", "small_defense", "large_defense"),
                              ("H1b", "small_dental", "large_healthcare"),
                              ("H1c", "small_medical", "large_healthcare")):
        pair = d[d["stratum"].isin([small, large])]
        est, se = ame_contrast(res, di, pair, "stratum", small, large)
        a, b = pair.loc[pair["stratum"] == small, "pwi"], pair.loc[pair["stratum"] == large, "pwi"]
        sd = pooled_sd(a, b)
        out[hid] = {"contrast": f"{small} - {large}", "n_small": int(len(a)), "n_large": int(len(b)),
                    "mean_small": float(a.mean()), "mean_large": float(b.mean()),
                    "adj_diff": est, "se": se, "ci_low": est - Z95 * se, "ci_high": est + Z95 * se,
                    "d_raw": float((a.mean() - b.mean()) / sd), "d_adj": est / sd,
                    "p_one_sided": one_sided_p(est / se, upper=True)}
    return out


def h2():
    from statsmodels.discrete.conditional_models import ConditionalLogit
    m = pd.read_csv(A / "matched_sets.csv", dtype={"frame_id": str, "domain": str})
    h = pd.read_csv(DATA / "posture" / "history.csv")
    df = m.merge(h, on=["domain", "index_date"], how="left")
    obs = df[HIST].notna().sum(axis=1)
    df["hist_pwi"] = (df[HIST].sum(axis=1, min_count=1) / obs).where(obs >= CFG["posture"]["min_indicators_hist_pwi"])
    # A set is analysable when its case and at least one control have a historical PWI
    ok = df.groupby("set_id").apply(lambda g: g.loc[g["case"] == 1, "hist_pwi"].notna().any()
                                    and g.loc[g["case"] == 0, "hist_pwi"].notna().any())
    dropped_sets = int((~ok).sum())
    df = df[df["set_id"].isin(ok[ok].index) & df["hist_pwi"].notna()].copy()
    ctrl = df[df["case"] == 0]["hist_pwi"]
    df["z"] = (df["hist_pwi"] - ctrl.mean()) / ctrl.std(ddof=1)
    res = ConditionalLogit(df["case"].values, df[["z"]].values, groups=df["set_id"].values).fit(disp=False)
    b, se = float(res.params[0]), float(res.bse[0])
    return {"H2": {"n_cases": int(df["case"].sum()), "n_controls": int((df["case"] == 0).sum()),
                   "sets_dropped_no_snapshot": dropped_sets, "log_or": b, "se": se,
                   "or_per_sd": float(np.exp(b)), "ci_low": float(np.exp(b - Z95 * se)), "ci_high": float(np.exp(b + Z95 * se)),
                   "auc": float(auc(df["hist_pwi"], df["case"])), "p_one_sided": one_sided_p(b / se, upper=True),
                   "match_level_region_share": float((m.loc[m["case"] == 1, "match_level"] == "region").mean())}}


def h3(t0):
    R, OUTER = CFG["military"]["primary_radius_miles"], CFG["military"]["buffer_outer_miles"]
    d = t0[t0["stratum"].isin(["small_dental", "small_medical"]) & t0["pwi"].notna() & t0["miles_to_base"].notna()].copy()
    d = d[(d["miles_to_base"] <= R) | (d["miles_to_base"] > OUTER)]
    d["mil"] = (d["miles_to_base"] <= R).astype(int)
    d = prep_covariates(d)
    res, di = frac_logit(f"pwi ~ mil + C(stratum) + {COVARIATES}", d)
    est, se = ame_contrast(res, di, d, "mil", 1, 0)
    sd = float(d["pwi"].std(ddof=1))
    bnd = CFG["analysis"]["tost_bound_sd"] * sd
    p_nonsup = one_sided_p((est + bnd) / se, upper=True)          # H0: military-serving better by >= bound
    p_tost = max(p_nonsup, one_sided_p((est - bnd) / se, upper=False))
    return {"H3": {"n_mil": int(d["mil"].sum()), "n_nonmil": int((1 - d["mil"]).sum()),
                   "mean_mil": float(d.loc[d["mil"] == 1, "pwi"].mean()), "mean_nonmil": float(d.loc[d["mil"] == 0, "pwi"].mean()),
                   "adj_diff": est, "se": se, "ci_low": est - Z95 * se, "ci_high": est + Z95 * se,
                   "ci90_low": est - 1.645 * se, "ci90_high": est + 1.645 * se, "bound": bnd, "sd_pwi": sd,
                   "p_one_sided": p_nonsup, "p_tost": p_tost,
                   "p_superiority": one_sided_p(est / se, upper=False)}}


def retro():
    t0 = pd.read_csv(A / "t0.csv", dtype={"frame_id": str, "state": str})
    t0["sample_part"] = t0["sample_part"].fillna("main")
    out = {}
    out.update(h1(t0))
    if (A / "matched_sets.csv").exists() and (DATA / "posture" / "history.csv").exists():
        out.update(h2())
    out.update(h3(t0))
    fam = [k for k in ("H1a", "H1b", "H1c", "H2", "H3") if k in out]
    adj = holm({k: out[k]["p_one_sided"] for k in fam})
    for k in fam:
        out[k]["p_holm"] = float(adj[k])
        out[k]["supported"] = bool(adj[k] < CFG["analysis"]["alpha_family"])
    (A / "confirmatory.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


def prospective(t0_date):
    t0 = pd.read_csv(A / "t0.csv", dtype={"frame_id": str})
    links = pd.read_csv(DATA / "link" / "linked_breaches.csv", parse_dates=["breach_date"])
    start = pd.Timestamp(t0_date)
    end = start + pd.DateOffset(months=CFG["periods"]["prospective_months"])
    ev = links[links["in_scope"] & (links["breach_date"] > start) & (links["breach_date"] <= end)]
    d = t0[t0["pwi"].notna()].copy()
    d["event"] = d["frame_id"].isin(ev["frame_id"]).astype(int)
    d["z"] = (d["pwi"] - d["pwi"].mean()) / d["pwi"].std(ddof=1)
    X = pd.get_dummies(d["stratum"], drop_first=True, dtype=float)
    X.insert(0, "z", d["z"])
    X.insert(0, "const", 1.0)
    events = int(d["event"].sum())
    if events / X.shape[1] < CFG["analysis"]["firth_events_per_param"]:
        beta, se = firth_logit(d["event"], X)
        method = "firth"
    else:
        import statsmodels.api as sm
        r = sm.Logit(d["event"], X).fit(disp=False)
        beta, se, method = r.params.values, r.bse.values, "ml"
    b, s = float(beta[1]), float(se[1])
    out = {"H2-P": {"events": events, "n": int(len(d)), "method": method, "or_per_sd": float(np.exp(b)),
                    "ci_low": float(np.exp(b - Z95 * s)), "ci_high": float(np.exp(b + Z95 * s)),
                    "p_one_sided": one_sided_p(b / s, upper=True), "window": [str(start.date()), str(end.date())]}}
    (A / "prospective.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    if sys.argv[1:2] == ["retro"]:
        retro()
    elif sys.argv[1:2] == ["prospective"]:
        prospective(sys.argv[2])
    else:
        sys.exit(__doc__)
