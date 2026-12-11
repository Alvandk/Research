"""Email and DNS posture: SPF, DMARC, DKIM (descriptive), MX platform, A records.

Only standard public DNS queries, capped at the configured global rate.

Output  data/posture/dns.csv

Usage   python3 -m collect.posture_dns data/frames/sample.csv [--workers 32]
"""
import argparse
import re
import sys
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from collect.dnsq import canary, q
from common import CFG, DATA

OUT = DATA / "posture"
OUT.mkdir(parents=True, exist_ok=True)
P = CFG["posture"]


def txt(records):
    return ["".join(re.findall(r'"([^"]*)"', r)) or r for r in records]


def spf_lookups(record, domain, depth=0, seen=None):
    """Count DNS-querying mechanisms (RFC 7208 section 4.6.4 limit of 10), following includes."""
    seen = seen or set()
    n = 0
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            n += 1
            target = t.split(":", 1)[-1].split("=", 1)[-1]
            if target not in seen and depth < 10:
                seen.add(target)
                sub = [r for r in txt(q(target, "TXT") or []) if r.lower().startswith("v=spf1")]
                if sub:
                    n += spf_lookups(sub[0], target, depth + 1, seen)
        elif t.startswith(("a", "mx", "ptr", "exists:")) and not t.startswith("all"):
            n += 1
    return n


def email_platform(mx):
    m = " ".join(mx).lower()
    if "protection.outlook.com" in m:
        return "m365"
    if "google.com" in m or "googlemail.com" in m:
        return "google"
    return "other" if mx else "none"


def measure(domain):
    row = {"domain": domain}
    t = q(domain, "TXT")
    if t is None:
        row.update(spf_missing=None, spf_permissive=None)
    else:
        spf = [r for r in txt(t) if r.lower().startswith("v=spf1")]
        row["spf_missing"] = int(not spf)
        if spf:
            rec = spf[0].lower()
            alls = re.findall(r"([+\-~?]?)all\b", rec)
            permissive = (not alls) or alls[-1] in ("+", "", "?")
            row["spf_permissive"] = int(permissive or spf_lookups(rec, domain) > 10 or len(spf) > 1)
        else:
            row["spf_permissive"] = 1
    d = q("_dmarc." + domain, "TXT")
    if d is None:
        row.update(dmarc_missing=None, dmarc_none=None)
    else:
        dm = [r for r in txt(d) if r.lower().startswith("v=dmarc1")]
        row["dmarc_missing"] = int(not dm)
        pol = re.search(r"\bp=(\w+)", dm[0].lower()) if dm else None
        row["dmarc_none"] = int((not dm) or (pol is None) or pol.group(1) == "none")
    row["dkim_found"] = int(any(q(f"{s}._domainkey.{domain}", "TXT") for s in P["dkim_selectors"]))
    mx = q(domain, "MX") or []
    row["email_platform"] = email_platform(mx)
    row["mx_hosts"] = ";".join(sorted(m.split()[-1].rstrip(".") for m in mx))
    a = q(domain, "A") or []
    w = q("www." + domain, "A") or []
    row["a_records"] = ";".join(sorted(set(a + w)))
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--out", default=str(OUT / "dns.csv"))
    a = ap.parse_args()
    doms = pd.read_csv(a.sample, dtype=str)["domain"].dropna().unique()
    canary()
    with ThreadPoolExecutor(a.workers) as ex:
        rows = list(ex.map(measure, doms))
    pd.DataFrame(rows).to_csv(a.out, index=False)
    print(f"{len(rows)} domains measured", file=sys.stderr)


if __name__ == "__main__":
    main()
