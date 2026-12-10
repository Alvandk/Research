#!/usr/bin/env python3
"""
Reference data for "Who Hosts the Agents?" -- run once per study, from two free CAIDA files.

  routeviews-rv2-YYYYMMDD-1200.pfx2as.gz   https://publicdata.caida.org/datasets/routing/routeviews-prefix2as/
  YYYYMMDD.as-org2info.txt.gz              https://publicdata.caida.org/datasets/as-organizations/

Outputs:
  baseline.csv       asn, web_hosts      announced IPv4 addresses per ASN, whole routed internet
                                         (overlapping prefixes counted once; multi-origin prefixes go to the first ASN)
  owners_auto.csv    asn, provider, parent, parent_country
                     CAIDA organization and its registration country for EVERY ASN. Start owners.csv from this,
                     then overwrite parent and parent_country by hand for the ASNs in asn_seen.csv
                     (ultimate parent from filings and company registers).

Usage:
  python3 prepare_reference.py pfx2as.gz as-org2info.txt.gz out_dir
"""
import collections
import csv
import gzip
import ipaddress
import os
import sys


def main():
    pfx, org, out = sys.argv[1:4]
    os.makedirs(out, exist_ok=True)

    nets = collections.defaultdict(list)
    with gzip.open(pfx, "rt") as f:
        for line in f:
            p, l, a = line.split()
            asn = a.replace(",", "_").split("_")[0]
            if asn.isdigit():
                nets[asn].append(ipaddress.ip_network(f"{p}/{l}", strict=False))
    with open(os.path.join(out, "baseline.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["asn", "web_hosts"])
        for asn, ns in nets.items():
            w.writerow([asn, sum(n.num_addresses for n in ipaddress.collapse_addresses(ns))])

    orgs, auts = {}, {}
    mode = None
    with gzip.open(org, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("# format:org_id"):
                mode = "org"
                continue
            if line.startswith("# format:aut"):
                mode = "aut"
                continue
            if line.startswith("#") or not line.strip():
                continue
            parts = line.rstrip("\n").split("|")
            if mode == "org":
                orgs[parts[0]] = (parts[2], parts[3])
            elif mode == "aut":
                auts[parts[0]] = parts[3]
    with open(os.path.join(out, "owners_auto.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["asn", "provider", "parent", "parent_country"])
        for asn, oid in auts.items():
            name, cc = orgs.get(oid, ("", ""))
            w.writerow([asn, name, name, cc])
    print(f"baseline: {len(nets)} ASNs; owners_auto: {len(auts)} ASNs")


if __name__ == "__main__":
    main()
