"""Data-type coding of California AG breach notices (RQ3 descriptive analysis).

sheet   Pre-fill a coding sheet for every linked CA notice with keyword suggestions. Coders confirm
        or correct each column (1/0). A second coder codes a random 20% sample (seeded).
kappa   Cohen's kappa per data type between coder 1 and coder 2.

Usage
  python3 -m link.code_notices sheet
  python3 -m link.code_notices kappa data/link/coding_c1.csv data/link/coding_c2.csv
"""
import re
import sys

import numpy as np
import pandas as pd

from common import CFG, DATA

OUT = DATA / "link"
TYPES = {
    "dt_ssn": r"social security",
    "dt_health": r"(medical|health|diagnos|treatment|clinical|prescription|dental record|patient)",
    "dt_insurance_id": r"(health insurance|member (id|number)|insurance (id|policy|information)|medicare|medicaid|tricare)",
    "dt_financial": r"(bank account|financial account|credit card|debit card|routing number|payment card)",
    "dt_license_passport": r"(driver.?s license|passport|state identification|government.issued id)",
    "dt_military_id": r"(military|dod id|department of defense id|tricare|edipi|service member|veteran)",
}


def sheet():
    links = pd.read_csv(OUT / "linked_breaches.csv", dtype=str)
    ca = links[links["breach_id"].str.startswith("CA-")].copy()
    ca["notice_id"] = ca["breach_id"].str[3:]
    text = pd.read_csv(DATA / "breaches" / "ca_notices_text.csv", dtype=str).set_index("notice_id")["text"].fillna("")
    for col, pat in TYPES.items():
        ca[col + "_suggested"] = ca["notice_id"].map(lambda i: int(bool(re.search(pat, text.get(i, ""), re.I))))
        ca[col] = ""
    keep = ["breach_id", "notice_id"] + [c for c in ca.columns if c.startswith("dt_")]
    ca[keep].to_csv(OUT / "coding_c1.csv", index=False)
    rng = np.random.default_rng(CFG["study"]["seed"])
    second = ca.loc[rng.random(len(ca)) < 0.2, ["breach_id", "notice_id"] + list(TYPES)]
    second.to_csv(OUT / "coding_c2.csv", index=False)   # second coder sees no suggestions
    print(f"{len(ca)} notices to code; {len(second)} double-coded", file=sys.stderr)


def cohen_kappa(a, b):
    a, b = np.asarray(a, int), np.asarray(b, int)
    po = (a == b).mean()
    pe = a.mean() * b.mean() + (1 - a.mean()) * (1 - b.mean())
    return float("nan") if pe == 1 else (po - pe) / (1 - pe)


def kappa(c1, c2):
    a = pd.read_csv(c1, dtype=str).set_index("breach_id")
    b = pd.read_csv(c2, dtype=str).set_index("breach_id")
    both = a.index.intersection(b.index)
    out = {t: cohen_kappa(a.loc[both, t].astype(int), b.loc[both, t].astype(int)) for t in TYPES}
    pd.Series(out, name="kappa").to_csv(OUT / "kappa.csv")
    print(pd.Series(out).round(3).to_string())


if __name__ == "__main__":
    if sys.argv[1:2] == ["sheet"]:
        sheet()
    elif sys.argv[1:2] == ["kappa"]:
        kappa(*sys.argv[2:4])
    else:
        sys.exit(__doc__)
