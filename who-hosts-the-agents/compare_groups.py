#!/usr/bin/env python3
"""
Comparison groups for "Who Hosts the Agents?": is the ownership pattern specific to AI-enabled attacks?

Maps each address in each group to its origin network (RouteViews pfx2as), codes the parent
jurisdiction with owners.csv, and compares the mix with the agentic attack hosts (chi-square).
Also writes a hosting-only baseline from PeeringDB networks typed as Content.

Free inputs (download the same day as the snapshot):
  C2IntelFeeds    https://github.com/drb-ra/C2IntelFeeds  feeds/IPC2s-90day.csv, IPPortC2s-90day.csv,
                  domainC2swithURLwithIP-90day.csv (90-day window), plus IPC2s-30day.csv and IPC2s.csv
  abuse.ch SSLBL  https://sslbl.abuse.ch/blacklist/sslipblacklist.csv
  IPsum           https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt   (level >= 3 kept)
  ET compromised  https://rules.emergingthreats.net/blockrules/compromised-ips.txt
  PeeringDB       https://www.peeringdb.com/api/net?fields=asn,info_type,info_types

Usage:
  python3 compare_groups.py hosts.csv pfx2as.gz owners.csv baseline.csv pdb_net.json comp_dir out_dir
Outputs: table5_comparison_groups.csv, comparison_tests.txt, h2_hosting_baseline.csv (aggregates only)
"""
import collections, csv, gzip, ipaddress, json, os, re, sys
import pandas as pd
from scipy import stats
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analysis import jclass, CLASSES

hosts, pfx, owners, baseline, pdbf, comp, out = sys.argv[1:8]
os.makedirs(out, exist_ok=True)
tbl = {}
for line in gzip.open(pfx, "rt"):
    p, l, a = line.split()
    if ":" not in p:
        tbl[(int(ipaddress.IPv4Address(p)), int(l))] = a.replace(",", "_").split("_")[0]
def lookup(ip):
    try:
        x = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return None
    for l in range(32, 7, -1):
        k = (x & (0xffffffff << (32 - l)) & 0xffffffff, l)
        if k in tbl:
            return tbl[k]
own = pd.read_csv(owners, dtype=str).set_index("asn")["parent_country"]
def ipset(path):
    s = set()
    if not os.path.exists(path):
        return s
    for line in open(path):
        if line.startswith("#"):
            continue
        m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        if m:
            s.add(m.group(1))
    return s
h = pd.read_csv(hosts, dtype=str)
agentic = set(h[h["exposed"] == "1"]["ip"])
c2 = set()
for f in ("IPC2s-90day.csv", "IPPortC2s-90day.csv", "domainC2swithURLwithIP-90day.csv",
          "IPC2s-30day.csv", "IPC2s.csv", "sslbl.csv"):
    c2 |= ipset(f"{comp}/{f}")
ipsum = set()
if os.path.exists(f"{comp}/ipsum.txt"):
    ipsum = {l.split()[0] for l in open(f"{comp}/ipsum.txt") if not l.startswith("#") and int(l.split()[1]) >= 3}
etc = ipset(f"{comp}/et_comp.txt")
groups = {"Agentic attack hosts": agentic, "Conventional C2 servers": c2 - agentic,
          "Multi-blocklist addresses": ipsum - agentic, "Compromised hosts": etc - agentic}
rows, counts = [], {}
for name, s in groups.items():
    c = collections.Counter()
    for ip in s:
        a = lookup(ip)
        if a:
            c[jclass(own.get(a))] += 1
    n = sum(c[k] for k in CLASSES)
    counts[name] = c
    rows.append({"group": name, "addresses": n, **{k: round(c[k] / n, 4) if n else 0 for k in CLASSES}})
pd.DataFrame(rows).to_csv(f"{out}/table5_comparison_groups.csv", index=False)
with open(f"{out}/comparison_tests.txt", "w") as f:
    for g in list(groups)[1:]:
        t = [[counts[x][k] for k in ("Allied", "China", "Other")] for x in ("Agentic attack hosts", g)]
        if min(sum(r) for r in t) > 0:
            chi, p, dof, _ = stats.chi2_contingency(t)
            f.write(f"agentic vs {g}: chi-square {chi:.1f}, df {dof}, p {p:.3g}\n")
pdb = json.load(open(pdbf))["data"]
content = {str(x["asn"]) for x in pdb if x.get("info_type") == "Content" or "Content" in (x.get("info_types") or [])}
b = pd.read_csv(baseline, dtype={"asn": str})
b = b[b["asn"].isin(content)]
b["cls"] = b["asn"].map(lambda a: jclass(own.get(a)))
s = b.groupby("cls")["web_hosts"].sum().reindex(CLASSES, fill_value=0)
pd.DataFrame({"parent_class": CLASSES, "hosting_baseline_share": (s / s.sum()).values}).to_csv(
    f"{out}/h2_hosting_baseline.csv", index=False)
print(open(f"{out}/comparison_tests.txt").read())
