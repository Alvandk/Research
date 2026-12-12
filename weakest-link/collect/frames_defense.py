"""Build the defense and other-small-business frames.

Inputs
  * SAM.gov Entity Management Public V2 monthly extract (pipe-delimited, layout v1.5).
    Public download from SAM.gov Data Services (Entity Registration / Public V2); ci/fetch_inputs.py sam
  * USASpending.gov DoD contract obligations to each recipient, FY2021-FY2026, as prime contractor
    (split by the contracting officers' small-business determination) and as subcontractor, pulled per
    fiscal year from the public recipient-aggregation API. Each fiscal year is saved on its own so an
    interrupted pull resumes.

Output  data/frames/defense_frame.csv  (one row per UEI)
        data/frames/other_small_frame.csv

Usage
  python3 -m collect.frames_defense usaspending          # pull DoD recipients (primes + subs)
  python3 -m collect.frames_defense sam PATH_TO_ZIP      # parse SAM extract and build frames
"""
import csv
import io
import sys
import time
import zipfile

import pandas as pd

from common import CFG, DATA, registrable_domain, session

OUT = DATA / "frames"
OUT.mkdir(parents=True, exist_ok=True)
API = "https://api.usaspending.gov/api/v2/search/spending_by_category/recipient/"

# SAM V2 public extract, 1-based column order from the published layout (v1.5, 2019-12-20)
COL = {"uei": 1, "extract_code": 6, "purpose": 7, "legal_name": 12, "dba": 13,
       "addr1": 16, "city": 18, "state": 19, "zip": 20, "country": 22,
       "url": 27, "primary_naics": 33, "naics_string": 35}


def _fiscal_years():
    start = int(CFG["periods"]["dod_awards_start"][:4]) + 1
    end = int(CFG["periods"]["dod_awards_end"][:4])
    for fy in range(start, end + 1):
        yield fy, f"{fy - 1}-10-01", f"{fy}-09-30"


def _page_all(payload, s):
    payload = dict(payload, limit=100, page=1)
    while True:
        for attempt in range(6):
            try:
                r = s.post(API, json=payload, timeout=300)
                if r.status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(10 * (attempt + 1))
        r.raise_for_status()
        d = r.json()
        yield from d["results"]
        if not d["page_metadata"].get("hasNext"):
            return
        payload["page"] += 1
        time.sleep(0.2)


def _pull_year(s, fy, a, b):
    dod = [{"type": "awarding", "tier": "toptier", "name": "Department of Defense"}]
    base = {"agencies": dod, "award_type_codes": ["A", "B", "C", "D"], "time_period": [{"start_date": a, "end_date": b}]}
    rows = []
    for size, role in (("small_business", "prime_small"), ("other_than_small_business", "prime_other"), (None, "sub")):
        f = dict(base)
        payload = {"filters": f}
        if size:
            f["recipient_type_names"] = [size]
        else:
            payload["spending_level"] = "subawards"
        for r in _page_all(payload, s):
            rows.append({"uei": r.get("uei"), "name": r.get("name"), "amount": r.get("amount") or 0, "role": role, "fy": fy})
    return pd.DataFrame(rows, columns=["uei", "name", "amount", "role", "fy"])


def pull_usaspending():
    s = session()
    chunks = OUT / "usaspending"
    chunks.mkdir(exist_ok=True)
    for fy, a, b in _fiscal_years():
        path = chunks / f"FY{fy}.csv"
        if path.exists():
            continue
        df = _pull_year(s, fy, a, b)
        df.to_csv(path.with_suffix(".tmp"), index=False)
        path.with_suffix(".tmp").rename(path)
        print(f"FY{fy}: {len(df)} recipient rows", file=sys.stderr, flush=True)
    df = pd.concat([pd.read_csv(f, dtype={"uei": str}) for f in sorted(chunks.glob("FY*.csv"))])
    df = df.dropna(subset=["uei"])
    df["uei"] = df["uei"].str.strip().str.upper()
    df.to_csv(OUT / "dod_award_rows.csv", index=False)
    pos = df.assign(amount=df["amount"].clip(lower=0))
    by_role = pos.pivot_table(index="uei", columns="role", values="amount", aggfunc="sum", fill_value=0)
    for c in ("prime_small", "prime_other", "sub"):
        if c not in by_role:
            by_role[c] = 0.0
    prime = by_role["prime_small"] + by_role["prime_other"]
    agg = pd.DataFrame({
        "name": df.groupby("uei")["name"].first(),
        "dod_obligations": df.groupby("uei")["amount"].sum(),
        "n_years": df.groupby("uei")["fy"].nunique(),
        "any_prime": prime > 0,
        # Share of the recipient's DoD prime obligations awarded under a small-business determination
        "award_small_share": (by_role["prime_small"] / prime).where(prime > 0),
    })
    agg.index.name = "uei"
    agg.to_csv(OUT / "dod_recipients.csv")
    print(f"{len(agg)} distinct DoD recipients", file=sys.stderr)


def _iter_sam(zip_path):
    z = zipfile.ZipFile(zip_path)
    inner = [n for n in z.namelist() if n.lower().endswith(".zip")]
    if inner:   # Data Services packages the extract as a zip inside a zip
        z = zipfile.ZipFile(io.BytesIO(z.read(inner[0])))
    with z:
        name = next(n for n in z.namelist() if n.lower().endswith((".dat", ".txt", ".csv")))
        with z.open(name) as fh:
            for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                if line.startswith(("BOF", "EOF")):
                    continue
                f = line.rstrip("\n").split("|")
                if len(f) < COL["naics_string"]:
                    continue
                yield {k: f[i - 1].strip() for k, i in COL.items()}


def _primary_small(primary, naics_string):
    """Small-business indicator for the primary NAICS: suffix Y/N/E on each ~-separated code."""
    for item in naics_string.split("~"):
        if item[:6] == primary and len(item) > 6:
            return {"Y": True, "N": False}.get(item[6].upper())
    return None


def build_from_sam(zip_path):
    rec = pd.read_csv(OUT / "dod_recipients.csv").set_index("uei")
    excl = tuple(CFG["other_small_excluded_naics_prefixes"])
    defense, other = [], []
    for e in _iter_sam(zip_path):
        if e["extract_code"] != "A" or e["country"] not in ("USA", "US"):
            continue
        small = _primary_small(e["primary_naics"], e["naics_string"])
        row = {"uei": e["uei"], "name": e["legal_name"], "dba": e["dba"], "address": e["addr1"],
               "city": e["city"], "state": e["state"], "zip": e["zip"][:5],
               "url": e["url"], "domain": registrable_domain(e["url"]),
               "primary_naics": e["primary_naics"], "sam_small": small}
        if e["uei"] in rec.index:
            r = rec.loc[e["uei"]]
            row.update(dod_obligations=r["dod_obligations"], any_prime=r["any_prime"],
                       award_small_share=r["award_small_share"])
            defense.append(row)
        elif small and not e["primary_naics"].startswith(excl):
            other.append(row)
    d = pd.DataFrame(defense)
    # Size: SAM small-business flag for the primary NAICS; when SAM is silent, the contracting
    # officers' size determination on DoD prime awards (majority rule).
    d["small"] = d["sam_small"]
    fill = d["small"].isna() & d["award_small_share"].notna()
    d.loc[fill, "small"] = d.loc[fill, "award_small_share"] >= 0.5
    d = d[d["small"].notna()]
    d["stratum"] = d["small"].map({True: "small_defense", False: "large_defense"})
    d.to_csv(OUT / "defense_frame.csv", index=False, quoting=csv.QUOTE_MINIMAL)
    o = pd.DataFrame(other)
    o["stratum"] = "other_small"
    o.to_csv(OUT / "other_small_frame.csv", index=False)
    print(d["stratum"].value_counts().to_string(), f"\nother_small {len(o)}", file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1] == "usaspending":
        pull_usaspending()
    elif sys.argv[1] == "sam":
        build_from_sam(sys.argv[2])
    else:
        sys.exit(__doc__)
