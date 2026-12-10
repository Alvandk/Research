"""Stratified random sampling with the registered seed.

draw      Combine frames, assign each organization a random rank within its stratum
          (seed from config), and write a candidate list three times each target
          (or the whole frame if smaller) for domain discovery.
finalize  After domain discovery, keep the first `target` organizations with a confirmed
          domain in rank order within each stratum. Small practices within the primary
          radius are topped up to the registered minimum. Sampling weights are recorded.

Usage
  python3 -m collect.sample draw
  python3 -m collect.sample finalize
"""
import sys

import numpy as np
import pandas as pd

from common import CFG, DATA

FR = DATA / "frames"
SEED = CFG["study"]["seed"]
R = CFG["military"]["primary_radius_miles"]


def draw():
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


def finalize():
    cand = pd.read_csv(FR / "candidates.csv", dtype=str)
    dom = pd.read_csv(FR / "domains.csv", dtype=str)
    c = cand.merge(dom, on="frame_id", how="left")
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
    {"draw": draw, "finalize": finalize}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
