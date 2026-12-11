"""Matched sets for the H2 case-control analysis.

Cases     frame organizations with an accepted, in-scope breach link first reported from
          periods.breach_retro_start to the freeze date (index date = breach date, else report date).
Controls  up to `matching_ratio` organizations from the T0 sample with no breach link since
          periods.breach_exclusion_lookback, exact-matched on stratum, state, size class and email platform.
          If fewer exact matches exist, state is relaxed to census region (recorded per set).

Inputs    data/link/linked_breaches.csv, data/analysis/cases_posture.csv (cases with domain, stratum,
          state, email_platform), data/analysis/t0.csv
Output    data/analysis/matched_sets.csv  (set_id, frame_id, domain, case, index_date, match_level)

Usage     python3 -m analysis.match_controls FREEZE_DATE
"""
import sys

import numpy as np
import pandas as pd

from common import CFG, DATA

A = DATA / "analysis"
REGION = {s: r for r, ss in {
    "NE": "CT ME MA NH RI VT NJ NY PA", "MW": "IL IN MI OH WI IA KS MN MO NE ND SD",
    "S": "DE DC FL GA MD NC SC VA WV AL KY MS TN AR LA OK TX",
    "W": "AZ CO ID MT NV NM UT WY AK CA HI OR WA"}.items() for s in ss.split()}


def size_class(stratum):
    return "small" if str(stratum).startswith(("small", "other")) else "large"


def build(freeze):
    links = pd.read_csv(DATA / "link" / "linked_breaches.csv", parse_dates=["breach_date"])
    cases = pd.read_csv(A / "cases_posture.csv", dtype=str)
    t0 = pd.read_csv(A / "t0.csv", dtype=str)
    ever = set(links["frame_id"])
    inscope = links[links["in_scope"] & (links["breach_date"] >= CFG["periods"]["breach_retro_start"]) &
                    (links["breach_date"] <= freeze)]
    first = inscope.sort_values("breach_date").drop_duplicates("frame_id")[["frame_id", "breach_date"]]
    cases = cases.merge(first, on="frame_id")
    pool = t0[~t0["frame_id"].isin(ever) & t0["domain"].notna()].copy()
    for df in (cases, pool):
        df["size_class"] = df["stratum"].map(size_class)
        df["region"] = df["state"].map(REGION).fillna("other")
    rng = np.random.default_rng(CFG["study"]["seed"])
    k = CFG["analysis"]["matching_ratio"]
    used, rows = set(), []
    for sid, c in enumerate(cases.sample(frac=1, random_state=CFG["study"]["seed"]).itertuples()):
        idx = c.breach_date.date().isoformat()
        rows.append({"set_id": sid, "frame_id": c.frame_id, "domain": c.domain, "case": 1, "index_date": idx, "match_level": ""})
        level = "state"
        cand = pool[(pool["stratum"] == c.stratum) & (pool["state"] == c.state) &
                    (pool["email_platform"] == c.email_platform) & ~pool["frame_id"].isin(used)]
        if len(cand) < k:
            level = "region"
            cand = pool[(pool["stratum"] == c.stratum) & (pool["region"] == c.region) &
                        (pool["email_platform"] == c.email_platform) & ~pool["frame_id"].isin(used)]
        pick = cand.iloc[rng.permutation(len(cand))[:k]]
        used |= set(pick["frame_id"])
        rows[-1]["match_level"] = level
        rows += [{"set_id": sid, "frame_id": p.frame_id, "domain": p.domain, "case": 0, "index_date": idx,
                  "match_level": level} for p in pick.itertuples()]
    m = pd.DataFrame(rows)
    m.to_csv(A / "matched_sets.csv", index=False)
    print(f"{m['case'].sum()} cases, {(m['case'] == 0).sum()} controls", file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    build(pd.Timestamp(sys.argv[1]))
