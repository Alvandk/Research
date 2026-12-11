"""Link breach records to frame organizations.

candidates  Generate candidate pairs (frame organization x breach record) on state plus a
            normalized-name similarity >= 0.85 (token-sort ratio). Writes a review sheet that
            contains names, states and dates only: no posture values (reviewers are blind to posture).
apply       Read the completed review sheet(s) and write the case list.

Review rules (fixed before linkage, as registered)
  * Accept when the breach entity is the same legal or trade name as the frame organization in
    the same state, allowing suffix/punctuation differences and a 'dba' match.
  * Reject parent/child confusion (a health system breach does not make each affiliated practice a case).
  * Reject when only a business associate is named and the frame organization appears only as a client.
  * When unsure, reject. A second reviewer independently reviews every accepted pair; disagreements
    are listed and the primary analysis uses reviewer 1, the robustness check uses agreed pairs only.

In scope (H2): HHS breach type containing 'Hacking/IT Incident'; CA AG notices whose letter describes
unauthorized access to a network, system or email account (pre-flagged by keywords, confirmed in review).

Usage
  python3 -m link.link_breaches candidates data/frames/sample_all.csv
  python3 -m link.link_breaches apply data/link/review_r1.csv [data/link/review_r2.csv]
"""
import re
import sys
from difflib import SequenceMatcher

import pandas as pd

from common import CFG, DATA, norm_name

OUT = DATA / "link"
OUT.mkdir(parents=True, exist_ok=True)
B = DATA / "breaches"
SCOPE_RE = re.compile(r"(unauthori[sz]ed (party|actor|third|individual|access)|ransomware|cyber ?(attack|incident|security incident)|"
                      r"network (intrusion|incident|security incident)|malware|encrypted (certain|some) (of our )?(systems|files)|"
                      r"email account|phishing|hack(ed|er|ing)|threat actor|criminal (actor|group))", re.I)
STATE_ABBR = None


def _tsr(a, b):
    a, b = " ".join(sorted(a.split())), " ".join(sorted(b.split()))
    return SequenceMatcher(None, a, b).ratio()


def load_breaches():
    h = pd.read_csv(B / "hhs_ocr.csv", dtype=str)
    h = pd.DataFrame({"breach_id": "HHS-" + h.index.astype(str), "source": "hhs", "entity": h["entity"],
                      "state": h["state"], "date": h["submission_date"], "breach_type": h["breach_type"],
                      "in_scope_auto": h["breach_type"].fillna("").str.contains("Hacking/IT Incident").astype(int)})
    c = pd.read_csv(B / "ca_ag.csv", dtype=str)
    t = pd.read_csv(B / "ca_notices_text.csv", dtype=str).set_index("notice_id")["text"].fillna("")
    c = pd.DataFrame({"breach_id": "CA-" + c["notice_id"], "source": "ca", "entity": c["entity"],
                      "state": "", "date": pd.to_datetime(c["reported_date"], format="%m/%d/%Y").dt.strftime("%Y-%m-%d"),
                      "breach_type": "", "in_scope_auto": c["notice_id"].map(lambda i: int(bool(SCOPE_RE.search(t.get(i, "")))))})
    b = pd.concat([h, c], ignore_index=True)
    b["nname"] = b["entity"].map(norm_name)
    b["date"] = pd.to_datetime(b["date"], errors="coerce")
    return b[b["date"] >= pd.Timestamp(CFG["periods"]["breach_exclusion_lookback"])]


def candidates(frame_path):
    """frame_path: every sampled organization (and the matched-control pool) with frame_id, name, dba, state."""
    f = pd.read_csv(frame_path, dtype=str).fillna("")
    f["nname"] = f["name"].map(norm_name)
    f["ndba"] = f.get("dba", "").map(norm_name) if "dba" in f else ""
    b = load_breaches()
    rows = []
    by_first = {}
    for r in b.itertuples():
        if r.nname:
            by_first.setdefault(r.nname.split()[0], []).append(r)
    for o in f.itertuples():
        for key in {o.nname.split()[0] if o.nname else "", o.ndba.split()[0] if o.ndba else ""} - {""}:
            for r in by_first.get(key, []):
                if r.source == "hhs" and r.state and r.state != o.state:
                    continue
                sim = max(_tsr(o.nname, r.nname), _tsr(o.ndba, r.nname) if o.ndba else 0)
                if sim >= 0.85:
                    rows.append({"frame_id": o.frame_id, "org_name": o.name, "org_dba": getattr(o, "dba", ""), "org_state": o.state,
                                 "org_city": getattr(o, "city", ""), "breach_id": r.breach_id, "breach_entity": r.entity,
                                 "breach_state": r.state, "breach_date": r.date.date(), "breach_type": r.breach_type,
                                 "in_scope_auto": r.in_scope_auto, "similarity": round(sim, 3),
                                 "decision": "", "in_scope_confirmed": "", "reviewer": "", "note": ""})
    sheet = pd.DataFrame(rows).drop_duplicates(["frame_id", "breach_id"]).sort_values(["similarity"], ascending=False)
    sheet.to_csv(OUT / "review_sheet.csv", index=False)
    print(f"{len(sheet)} candidate pairs for review", file=sys.stderr)


def apply(r1, r2=None):
    a = pd.read_csv(r1, dtype=str)
    acc = a[a["decision"].str.upper() == "Y"].copy()
    acc["in_scope"] = acc["in_scope_confirmed"].fillna(acc["in_scope_auto"]).astype(str).str.upper().isin(["1", "Y", "TRUE"])
    if r2:
        b = pd.read_csv(r2, dtype=str)
        agreed = set(b.loc[b["decision"].str.upper() == "Y", "breach_id"] + "|" + b.loc[b["decision"].str.upper() == "Y", "frame_id"])
        acc["agreed"] = (acc["breach_id"] + "|" + acc["frame_id"]).isin(agreed)
        acc.loc[~acc["agreed"], ["frame_id", "breach_id"]].to_csv(OUT / "disagreements.csv", index=False)
    else:
        acc["agreed"] = pd.NA
    acc["breach_date"] = pd.to_datetime(acc["breach_date"])
    acc.to_csv(OUT / "linked_breaches.csv", index=False)
    print(f"{len(acc)} accepted links; {acc['in_scope'].sum()} in scope", file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1:2] == ["candidates"]:
        candidates(sys.argv[2])
    elif sys.argv[1:2] == ["apply"]:
        apply(*sys.argv[2:4])
    else:
        sys.exit(__doc__)
