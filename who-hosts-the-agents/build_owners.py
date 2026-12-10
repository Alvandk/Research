#!/usr/bin/env python3
"""
Build owners.csv from CAIDA (owners_auto.csv) plus hand-coded overrides.

  owner_overrides.csv  asn, provider, parent, parent_country, evidence_level, evidence
     A = parent documented in filings or company records
     B = registered in an allied country but operated from elsewhere (registry addresses,
         address-space holder, host geolocation); coded to the operating jurisdiction
     C = registration country only

Outputs:
  owners.csv             best-evidence coding (overrides applied)       -> main analysis
  owners_registered.csv  registration country for every ASN (B undone) -> robustness check

Usage: python3 build_owners.py owners_auto.csv owner_overrides.csv out_dir
"""
import csv, os, sys

auto, over, out = sys.argv[1:4]
rows = {r["asn"]: r for r in csv.DictReader(open(auto))}
ov = {r["asn"]: r for r in csv.DictReader(open(over))}
f1 = csv.writer(open(os.path.join(out, "owners.csv"), "w", newline=""))
f2 = csv.writer(open(os.path.join(out, "owners_registered.csv"), "w", newline=""))
hdr = ["asn", "provider", "parent", "parent_country", "evidence_level"]
f1.writerow(hdr); f2.writerow(hdr)
for asn in sorted(set(rows) | set(ov), key=int):
    base = rows.get(asn, {"provider": "", "parent": "", "parent_country": ""})
    o = ov.get(asn)
    if o:
        f1.writerow([asn, o["provider"], o["parent"], o["parent_country"], o["evidence_level"]])
        reg = base["parent_country"] if o["evidence_level"] == "B" else o["parent_country"]
        f2.writerow([asn, o["provider"], o["parent"], reg, o["evidence_level"]])
    else:
        f1.writerow([asn, base["provider"], base["parent"], base["parent_country"], "C"])
        f2.writerow([asn, base["provider"], base["parent"], base["parent_country"], "C"])
print(f"{len(ov)} overrides applied")
