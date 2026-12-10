"""Seed-source sensitivity: parent-jurisdiction mix by reporting source, and leave-one-source-out."""
import sys, pandas as pd
from scipy.stats import chi2_contingency
from analysis import jclass, wilson
hosts, owners, date = sys.argv[1], sys.argv[2], sys.argv[3]
h = pd.read_csv(hosts, dtype=str); h = h[(h.snapshot_date == date) & (h.exposed == "1")]
o = pd.read_csv(owners, dtype=str)[["asn", "parent_country"]]
d = h.merge(o, on="asn", how="left"); d["cls"] = d.parent_country.map(jclass)
cls = ["Allied", "China", "Russia", "Iran", "Other"]
rows = []
def add(label, s):
    n = len(s); r = {"subset": label, "n": n}
    for c in ["Allied", "China"]:
        k = (s.cls == c).sum(); lo, hi = wilson(k, n)
        r[c] = f"{100*k/n:.1f} ({100*lo:.1f}-{100*hi:.1f})"
    r["Other+RU+IR"] = f"{100*s.cls.isin(['Other','Russia','Iran']).mean():.1f}"
    rows.append(r)
add("All sources", d)
for src, s in d.groupby("framework"): add(f"Only {src}", s)
for src in sorted(d.framework.unique()): add(f"Without {src}", d[d.framework != src])
t = pd.DataFrame(rows); print(t.to_string(index=False))
ct = pd.crosstab(d.framework, d.cls.where(d.cls.isin(["Allied", "China"]), "Other"))
chi, p, dof, _ = chi2_contingency(ct); print(f"\nsource x class chi2={chi:.1f} df={dof} p={p:.2g}")
print(ct)
t.to_csv("sensitivity_by_source.csv", index=False)
