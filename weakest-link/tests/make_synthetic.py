"""Synthetic fixture for checking that the analysis code runs end to end.

Every value is random. Nothing here is data about any real organization, and nothing produced
from this fixture is used in the paper.

Usage   WL_DATA=/tmp/wl_test python3 tests/make_synthetic.py
"""
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analysis.build_dataset import IND  # noqa: E402

D = Path(os.environ["WL_DATA"])
for sub in ("frames", "posture", "analysis", "link", "breaches"):
    (D / sub).mkdir(parents=True, exist_ok=True)
rng = np.random.default_rng(1)
STATES = ["CA", "TX", "VA", "FL", "NC", "WA", "GA", "NY", "OH", "CO"]
N = {"small_defense": 900, "large_defense": 250, "small_dental": 900, "small_medical": 900,
     "large_healthcare": 250, "other_small": 900}
BASE = {"small_defense": 0.38, "large_defense": 0.26, "small_dental": 0.45, "small_medical": 0.42,
        "large_healthcare": 0.24, "other_small": 0.40}
rows = []
i = 0
for st, n in N.items():
    for _ in range(n):
        i += 1
        rows.append({"frame_id": f"T-{i}", "stratum": st, "state": rng.choice(STATES), "name": f"Org {i}",
                     "domain": f"org{i}.test", "sample_part": "main", "weight": 10.0,
                     "taxonomy": "hospital" if st == "large_healthcare" and rng.random() < 0.5 else "x",
                     "miles_to_base": rng.uniform(0, 80) if st in ("small_dental", "small_medical") else np.nan,
                     "dod_obligations": rng.lognormal(12, 2) if "defense" in st else np.nan,
                     "award_small_share": (float(rng.random() < (0.9 if st == "small_defense" else 0.1)) if "defense" in st else np.nan)})
s = pd.DataFrame(rows)
s.to_csv(D / "frames" / "sample.csv", index=False)
p = s["stratum"].map(BASE).values
ind = {c: (rng.random(len(s)) < np.clip(p + rng.normal(0, 0.15, len(s)), 0.02, 0.95)).astype(float) for c in IND}
X = pd.DataFrame(ind)
X.loc[rng.random(len(s)) < 0.03, "eol_software"] = np.nan
dom = pd.DataFrame({"frame_id": s["frame_id"], "domain": s["domain"], "method": "generated", "confidence": 1.0,
                    "web_no_https": X["web_no_https"], "web_cert_bad": X["web_cert_bad"], "web_no_hsts": X["web_no_hsts"]})
dom.to_csv(D / "frames" / "domains.csv", index=False)
pd.DataFrame({"domain": s["domain"], "spf_missing": X["spf_missing"], "spf_permissive": X["spf_permissive"],
              "dmarc_missing": X["dmarc_missing"], "dmarc_none": X["dmarc_none"],
              "dkim_found": (rng.random(len(s)) < 0.5).astype(int),
              "email_platform": rng.choice(["m365", "google", "other"], len(s)), "mx_hosts": "", "a_records": "192.0.2.1"}
             ).to_csv(D / "posture" / "dns.csv", index=False)
pd.DataFrame({"domain": s["domain"], "n_ips_observed": 2, "n_ips_attributed": 1,
              "no_attributable_ip": (rng.random(len(s)) < 0.2).astype(int),
              "hosting_type": rng.choice(["dedicated", "shared", "cdn_cloud"], len(s)),
              "eol_software": X["eol_software"], "rdp_exposed": X["rdp_exposed"], "smb_telnet_db_exposed": X["smb_telnet_db_exposed"],
              "vpn_kev": X["vpn_kev"], "kev_exposed": X["kev_exposed"], "vpn_exposed": (rng.random(len(s)) < 0.1).astype(int)}
             ).to_csv(D / "posture" / "exposure.csv", index=False)
pd.DataFrame({"domain": s["domain"], "created": [f"{rng.integers(1998, 2025)}-06-01" for _ in range(len(s))]}
             ).to_csv(D / "posture" / "rdap.csv", index=False)

# Matched sets: 160 cases with higher historical weakness, 4 controls each
small = s[s["stratum"].str.startswith("small")].sample(800, random_state=2)
sets, hist = [], []
for k in range(160):
    grp = small.iloc[k * 5:(k + 1) * 5]
    idx = f"2024-{rng.integers(1, 13):02d}-15"
    for j, r in enumerate(grp.itertuples()):
        case = int(j == 0)
        sets.append({"set_id": k, "frame_id": r.frame_id, "domain": r.domain, "case": case, "index_date": idx, "match_level": "state"})
        pr = 0.45 + 0.10 * case
        hv = {c: float(rng.random() < pr) for c in IND[4:8]}
        hist.append({"domain": r.domain, "index_date": idx, "n_hosts": 3, "snapshot_date": idx, **hv})
pd.DataFrame(sets).to_csv(D / "analysis" / "matched_sets.csv", index=False)
pd.DataFrame(hist).to_csv(D / "posture" / "history.csv", index=False)

# Prospective events and linked CA notices
ev = s.sample(25, random_state=3)
links = pd.DataFrame({"frame_id": ev["frame_id"], "breach_id": [f"CA-sb24-{k}" for k in range(25)],
                      "breach_date": "2027-06-01", "in_scope": True, "agreed": True})
links.to_csv(D / "link" / "linked_breaches.csv", index=False)
code = pd.DataFrame({"breach_id": links["breach_id"], "notice_id": links["breach_id"].str[3:]})
for c in ["dt_ssn", "dt_health", "dt_insurance_id", "dt_financial", "dt_license_passport", "dt_military_id"]:
    code[c] = (rng.random(len(code)) < 0.5).astype(int)
code.to_csv(D / "link" / "coding_c1.csv", index=False)
print("synthetic fixture written to", D)
