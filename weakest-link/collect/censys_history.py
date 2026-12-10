"""Historical exposure snapshots for the H2 case-control analysis (Censys BigQuery, research access).

For each matched set, hosts are found in the Censys snapshot closest to and at most 180 days
before the index date, by DNS or certificate names ending in the organization's domain.
The same attribution and scoring rules as collect.exposure are applied.

The BigQuery table and field names are set in config/study.yaml (censys_history block) and must
be checked against the dataset schema that Censys grants:  python3 -m collect.censys_history schema

Usage
  python3 -m collect.censys_history schema
  python3 -m collect.censys_history pull data/analysis/matched_sets.csv
"""
import json
import sys

import pandas as pd

from collect import exposure as X
from common import CFG, DATA

H = CFG.get("censys_history", {})
OUT = DATA / "posture"

SQL = """
SELECT host_identifier.ipv4 AS ip, {date_col} AS snapshot_date, TO_JSON_STRING(t) AS host
FROM `{table}` AS t
WHERE {date_col} = (
    SELECT MAX({date_col}) FROM `{table}`
    WHERE {date_col} BETWEEN DATE_SUB(@index_date, INTERVAL {max_days} DAY) AND @index_date)
  AND (EXISTS (SELECT 1 FROM UNNEST(dns.names) n WHERE ENDS_WITH(LOWER(n), @dom))
       OR EXISTS (SELECT 1 FROM UNNEST(services) s, UNNEST(s.tls.certificates.leaf_data.names) c
                  WHERE ENDS_WITH(LOWER(c), @dom)))
"""


def client():
    from google.cloud import bigquery
    return bigquery.Client(project=H.get("billing_project"))


def schema():
    c = client()
    t = c.get_table(H["table"])
    for f in t.schema:
        print(f.name, f.field_type)


def pull(matched_path):
    from google.cloud import bigquery
    c = client()
    m = pd.read_csv(matched_path, dtype=str)
    rows = []
    for (dom, idx), _ in m.groupby(["domain", "index_date"]):
        job = c.query(SQL.format(table=H["table"], date_col=H.get("date_col", "snapshot_date"),
                                 max_days=CFG["posture"]["hist_snapshot_max_days_before"]),
                      job_config=bigquery.QueryJobConfig(query_parameters=[
                          bigquery.ScalarQueryParameter("index_date", "DATE", idx),
                          bigquery.ScalarQueryParameter("dom", "STRING", "." + dom.lower())]))
        hosts = [json.loads(r["host"]) for r in job.result()]
        snap = None
        ind = {"domain": dom, "index_date": idx, "n_hosts": len(hosts)}
        if hosts:
            snap = str(job.result().to_dataframe()["snapshot_date"].iloc[0])
            vals = {"tls_old": 0, "rdp_exposed": 0, "smb_telnet_db_exposed": 0, "vpn_kev": 0, "kev_exposed": 0}
            kev_ids = {v["cveID"] for v in json.loads((OUT / "kev.json").read_text())["vulnerabilities"]}
            for h in hosts:
                for svc in X._services(h):
                    port = int(svc.get("port") or 0)
                    vals["tls_old"] |= int(bool(X._tls_versions(svc)))
                    vals["rdp_exposed"] |= int(port in CFG["posture"]["risky_services"]["rdp"])
                    vals["smb_telnet_db_exposed"] |= int(port in CFG["posture"]["risky_services"]["smb_telnet_db"])
                    on_kev = bool(X._cves(svc) & kev_ids)
                    vals["kev_exposed"] |= int(on_kev)
                    vals["vpn_kev"] |= int(on_kev and any(v in X._sw_text(svc) for v in CFG["posture"]["vpn_products"]))
            web = [s for h in hosts for s in X._services(h) if int(s.get("port") or 0) == 443]
            blob = json.dumps(web).lower()
            vals["web_no_https"] = int(not web)
            vals["web_cert_bad"] = int(bool(web) and ('"trusted": false' in blob or '"expired": true' in blob
                                                       or '"browser_trusted": false' in blob))
            vals["web_no_hsts"] = int(not web or "strict-transport-security" not in blob)
            ind.update(vals)
        ind["snapshot_date"] = snap
        rows.append(ind)
    pd.DataFrame(rows).to_csv(OUT / "history.csv", index=False)


if __name__ == "__main__":
    if sys.argv[1:2] == ["schema"]:
        schema()
    elif sys.argv[1:2] == ["pull"]:
        pull(sys.argv[2])
    else:
        sys.exit(__doc__)
