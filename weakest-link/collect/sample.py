"""Stratified random sampling with the registered seed.

draw      Combine frames, assign each organization a random rank within its stratum
          (seed from config), and write a candidate list three times each target
          (or the whole frame if smaller) for domain discovery.
extend    After a first discovery pass, add the next organizations in rank order for any stratum
          whose confirmed count is short of its target (registered stopping rule: collect until the
          target is reached or the frame is exhausted). The number added is sized from the stratum's
          observed confirmation rate; the rerun of domain discovery skips organizations already done.
finalize  After domain discovery, keep the first `target` organizations with a confirmed
          domain in rank order within each stratum. Small practices within the primary
          radius are topped up to the registered minimum. Sampling weights are recorded.

Usage
  python3 -m collect.sample draw
  python3 -m collect.sample extend
  python3 -m collect.sample finalize
"""
import sys

import numpy as np
import pandas as pd

from common import CFG, DATA

FR = DATA / "frames"
SEED = CFG["study"]["seed"]
R = CFG["military"]["primary_radius_miles"]


def _ranked():
    d = pd.read_csv(FR / "defense_frame.csv", dtype=str)
    o = pd.read_csv(FR / "other_small_frame.csv", dtype=str)
    h = pd.read_csv(FR / "health_frame.csv", dtype=str)
    mil = FR / "health_military.csv"
    if mil.exists():
        m = pd.read_csv(mil, dtype=str)[["nname", "state", "stratum", "miles_to_base"] + (["tdp_network"] if "tdp_network" in pd.read_csv(mil, nrows=1).columns else [])]
        h = h.merge(m, on=["nname", "state", "stratum"], how="left")
    d["frame_id"] = "D-" + d["uei"]
    o["frame_id"] = "O-" + o["uei"]
    h["frame_id"] = "H-" + h["npi"].fillna("") + "-" + h["nname"].str[:20].str.replace(" ", "_") + "-" + h["state"]
    allf = pd.concat([d, o, h], ignore_index=True).drop_duplicates("frame_id")
    rng = np.random.default_rng(SEED)
    allf["rank"] = rng.permutation(len(allf))
    allf["rank"] = allf.groupby("stratum")["rank"].rank(method="first").astype(int)
    allf["miles_to_base"] = pd.to_numeric(allf.get("miles_to_base"), errors="coerce")
    allf["near_base"] = allf["miles_to_base"] <= R
    return allf


def draw():
    allf = _ranked()
    keep = []
    for st, g in allf.groupby("stratum"):
        tgt = CFG["strata"][st]["target"]
        sel = g.nsmallest(3 * tgt, "rank")
        if st in ("small_dental", "small_medical"):   # extra near-base candidates for the RQ3 minimum
            sel = pd.concat([sel, g[g["near_base"]].nsmallest(3 * CFG["size_rules"]["min_near_base_small_practices"], "rank")])
        keep.append(sel.drop_duplicates("frame_id"))
    cand = pd.concat(keep)
    allf.groupby("stratum").size().rename("frame_n").to_csv(FR / "frame_sizes.csv")
    cand.to_csv(FR / "candidates.csv", index=False)
    print(cand["stratum"].value_counts().to_string(), file=sys.stderr)


def _confirmed():
    cand = pd.read_csv(FR / "candidates.csv", dtype=str)
    dom = pd.read_csv(FR / "domains.csv", dtype=str)
    # The confirmed domain comes from discovery, not from the frame's own URL field
    cand = cand.drop(columns=[c for c in dom.columns if c != "frame_id" and c in cand.columns])
    return cand.merge(dom, on="frame_id", how="left")


def extend():
    c = _confirmed()
    c["ok"] = c["domain"].fillna("") != ""
    allf = _ranked()
    have = set(c["frame_id"])
    add, report = [], []
    for st, g in c.groupby("stratum"):
        tgt = CFG["strata"][st]["target"]
        conf = int(g["ok"].sum())
        rate = max(conf / max(len(g), 1), 0.01)
        short = tgt - conf
        pool = allf[(allf["stratum"] == st) & ~allf["frame_id"].isin(have)].sort_values("rank")
        n = 0 if short <= 0 else min(len(pool), int(np.ceil(1.4 * short / rate)))
        add.append(pool.head(n))
        report.append({"stratum": st, "target": tgt, "candidates": len(g), "confirmed": conf,
                       "rate": round(rate, 4), "added": n, "frame_left_after": len(pool) - n})
    new = pd.concat(add)
    if len(new):
        pd.concat([pd.read_csv(FR / "candidates.csv", dtype=str), new.astype(str)], ignore_index=True) \
            .to_csv(FR / "candidates.csv", index=False)
    pd.DataFrame(report).to_csv(FR / "candidate_extension.csv", index=False)
    print(pd.DataFrame(report).to_string(index=False), file=sys.stderr)


def finalize():
    c = _confirmed()
    c["rank"] = c["rank"].astype(int)
    c["near_base"] = c["near_base"].astype(str) == "True"
    c["confirmed"] = c["domain"].fillna("") != ""
    sizes = pd.read_csv(FR / "frame_sizes.csv").set_index("stratum")["frame_n"]
    out = []
    for st, g in c[c["confirmed"]].groupby("stratum"):
        g = g.sort_values("rank").drop_duplicates("domain")
        tgt = CFG["strata"][st]["target"]
        main = g.head(tgt).copy()
        main["sample_part"] = "main"
        if st in ("small_dental", "small_medical"):
            need = CFG["size_rules"]["min_near_base_small_practices"] // 2 - main["near_base"].sum()
            if need > 0:
                extra = g[g["near_base"] & ~g["frame_id"].isin(main["frame_id"])].head(need).copy()
                extra["sample_part"] = "near_base_topup"
                main = pd.concat([main, extra])
        main["weight"] = sizes.get(st, len(main)) / len(main)
        out.append(main)
    s = pd.concat(out)
    s.loc[s["sample_part"] == "near_base_topup", "weight"] = np.nan   # excluded from weighted descriptives
    s.to_csv(FR / "sample.csv", index=False)
    excl = c.groupby("stratum").agg(candidates=("frame_id", "size"), confirmed=("confirmed", "sum"))
    excl.to_csv(FR / "domain_exclusions_by_stratum.csv")
    print(s.groupby(["stratum", "sample_part"]).size().to_string(), file=sys.stderr)


if __name__ == "__main__":
    {"draw": draw, "extend": extend, "finalize": finalize}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
