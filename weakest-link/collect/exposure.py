"""Exposure and software indicators from third-party data only (no contact with any organization's hosts).

Steps
  ct          Subdomains per domain from Certificate Transparency (crt.sh).
  resolve     A records for those subdomains, plus the domain's own A and self-hosted MX records
              (public DNS) -> candidate IPs per organization.
  internetdb  Shodan InternetDB record for each candidate IP: open ports, CPEs, CVEs, hostnames, tags.
              Free for non-commercial use, no key, refreshed weekly by Shodan.
  kev         CISA Known Exploited Vulnerabilities catalog.
  score       IP attribution rules and indicators 7, 9-12 per organization.

Outputs  data/posture/ct_subdomains.csv, ips.csv, internetdb.jsonl, kev.json, exposure.csv
Usage    python3 -m collect.exposure ct|resolve|internetdb|kev|score data/frames/sample.csv
"""
import json
import sys
import time
from datetime import date

import pandas as pd

from collect.dnsq import canary, q
from collect.eol import check as eol_check
from common import CFG, DATA, Appender, RateLimiter, session

OUT = DATA / "posture"
OUT.mkdir(parents=True, exist_ok=True)
P = CFG["posture"]
CT_LIMIT = RateLimiter(1)        # crt.sh is a shared community service
IDB_LIMIT = RateLimiter(P.get("internetdb_qps", 1))
SHARED_TAGS = {"cdn", "cloud"}
EOL_TAGS = {"eol-product", "eol-os"}


CT_SQL = ("SELECT DISTINCT lower(cai.NAME_VALUE) FROM certificate_and_identities cai "
          "WHERE plainto_tsquery('certwatch', %s) @@ identities(cai.CERTIFICATE) AND cai.NAME_VALUE ILIKE %s LIMIT 5000")


def _ct_http(s, d):
    for _ in range(2):
        try:
            CT_LIMIT.wait()
            r = s.get("https://crt.sh/", params={"q": f"%.{d}", "output": "json", "exclude": "expired"}, timeout=60)
            return {n.strip().lower().lstrip("*.") for e in r.json() for n in e["name_value"].split("\n")}
        except Exception:
            time.sleep(5)
    return set()


def ct(sample, workers=4):
    """Subdomains from Certificate Transparency (crt.sh), through crt.sh's public read-only database
    (the same data as its web search, which answers too slowly for this sample). Each worker keeps one
    connection; a query the server cancels for size falls back to the web search. Appends per domain;
    a rerun skips domains already looked up."""
    import threading
    from concurrent.futures import ThreadPoolExecutor, as_completed
    import psycopg2
    app = Appender(OUT / "ct_subdomains.csv", ["domain", "name"], "domain")
    doms = [d for d in pd.read_csv(sample, dtype=str)["domain"].dropna().unique() if d not in app.done]
    print(f"{len(app.done)} domains done earlier, {len(doms)} to go", flush=True)
    local = threading.local()
    s = session()

    def conn():
        if getattr(local, "c", None) is None or local.c.closed:
            local.c = psycopg2.connect(host="crt.sh", port=5432, user="guest", dbname="certwatch", connect_timeout=30)
            local.c.autocommit = True
        return local.c

    def one(d):
        names = None
        for _ in range(3):
            try:
                cur = conn().cursor()
                cur.execute(CT_SQL, (d, "%" + d))
                names = {r[0].strip().lstrip("*.") for r in cur.fetchall()}
                break
            except psycopg2.errors.QueryCanceled:
                names = _ct_http(s, d)
                break
            except Exception:
                try:
                    local.c.close()
                except Exception:
                    pass
                local.c = None
                time.sleep(10)
        if names is None:
            names = _ct_http(s, d)
        names = {n for n in names if n == d or n.endswith("." + d)} | {d, "www." + d}
        return [{"domain": d, "name": n} for n in sorted(names)][:200]   # cap per organization

    with ThreadPoolExecutor(workers) as ex:
        futs = [ex.submit(one, d) for d in doms]
        for i, f in enumerate(as_completed(futs), 1):
            app.write(f.result())
            if i % 500 == 0:
                print(f"{i}/{len(doms)}", flush=True)
    app.close()


def _a(name):
    return [ip for ip in (q(name, "A") or []) if ip.count(".") == 3]


def resolve(sample):
    canary()
    from concurrent.futures import ThreadPoolExecutor
    sub = pd.read_csv(OUT / "ct_subdomains.csv", dtype=str).dropna()
    own = (sub["name"] == sub["domain"]) | sub.apply(lambda r: r["name"].endswith("." + r["domain"]), axis=1)
    sub = sub[own]          # names under the organization's own domain only
    dns_ = pd.read_csv(OUT / "dns.csv", dtype=str).set_index("domain")
    with ThreadPoolExecutor(32) as ex:
        ips = list(ex.map(_a, sub["name"]))
    rows = [{"domain": d, "name": n, "ip": ip, "source": "ct"} for d, n, lst in zip(sub["domain"], sub["name"], ips) for ip in lst]
    for d, r in dns_.iterrows():
        for ip in str(r.get("a_records", "")).split(";"):
            if ip and ip != "nan":
                rows.append({"domain": d, "name": d, "ip": ip, "source": "a"})
        for mx in str(r.get("mx_hosts", "")).split(";"):
            if mx and (mx == d or mx.endswith("." + d)):   # self-hosted mail only
                rows += [{"domain": d, "name": mx, "ip": ip, "source": "mx"} for ip in _a(mx)]
    df = pd.DataFrame(rows)
    df["rank"] = df["source"].map({"a": 0, "mx": 1, "ct": 2})
    df.sort_values("rank").drop_duplicates(["domain", "ip"]).drop(columns="rank").to_csv(OUT / "ips.csv", index=False)


def internetdb(sample):
    s = session()
    path = OUT / "internetdb.jsonl"
    done = {json.loads(line)["ip"] for line in path.open()} if path.exists() else set()
    ips = sorted(set(pd.read_csv(OUT / "ips.csv", dtype=str)["ip"]) - done)
    with path.open("a") as fh:
        for ip in ips:
            IDB_LIMIT.wait()
            for attempt in range(4):
                try:
                    r = s.get(f"https://internetdb.shodan.io/{ip}", timeout=30)
                except Exception:
                    time.sleep(5)
                    continue
                if r.status_code == 429:
                    time.sleep(15 * (attempt + 1))
                    continue
                break
            else:
                continue
            body = r.json() if r.status_code == 200 else {}
            # 404 = Shodan has no open service recorded for the IP: observed, nothing exposed
            fh.write(json.dumps({"ip": ip, "status": r.status_code, "looked_up": date.today().isoformat(),
                                 "host": body}) + "\n")


def kev(_sample=None):
    r = session().get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=60)
    r.raise_for_status()
    (OUT / "kev.json").write_text(r.text)
    print(f"KEV catalog: {len(r.json()['vulnerabilities'])} entries", file=sys.stderr)


def score(sample, on=None):
    on = on or date.today()
    ips = pd.read_csv(OUT / "ips.csv", dtype=str)
    kev_ids = {v["cveID"] for v in json.loads((OUT / "kev.json").read_text())["vulnerabilities"]}
    hosts = {}
    for line in (OUT / "internetdb.jsonl").open():
        j = json.loads(line)
        if j["status"] == 200:
            hosts[j["ip"]] = j["host"]
        elif j["status"] == 404:
            hosts[j["ip"]] = {"ports": [], "cpes": [], "vulns": [], "hostnames": [], "tags": []}
    dom = DATA / "frames" / "domains.csv"
    hdr = pd.read_csv(dom, dtype=str).set_index("domain")["server_headers"].to_dict() if dom.exists() else {}
    rdp, other, vpn = set(P["risky_services"]["rdp"]), set(P["risky_services"]["smb_telnet_db"]), P["vpn_products"]
    rows = []
    for d, g in ips.groupby("domain"):
        attributed, observed, web_class = [], 0, []
        web_ips = set(g.loc[g["source"] == "a", "ip"])
        for ip in g["ip"].unique():
            h = hosts.get(ip)
            if h is None:
                continue
            observed += 1
            tags = set(h.get("tags") or [])
            foreign = {n for n in h.get("hostnames") or [] if not n.lower().endswith(d)}
            if tags & SHARED_TAGS:
                web_class += ["cdn_cloud"] if ip in web_ips else []
                continue
            if len(foreign) > P["shared_host_domain_threshold"]:
                web_class += ["shared"] if ip in web_ips else []
                continue
            web_class += ["dedicated"] if ip in web_ips else []
            attributed.append(h)
        hosting = next((c for c in ("dedicated", "shared", "cdn_cloud") if c in web_class), "unknown")
        ind = {"domain": d, "n_ips_observed": observed, "n_ips_attributed": len(attributed),
               "no_attributable_ip": int(len(attributed) == 0), "hosting_type": hosting}
        hdr_eol = eol_check([hdr.get(d, "")], on) if isinstance(hdr.get(d), str) else None
        if observed == 0:
            ind.update(eol_software=hdr_eol, rdp_exposed=None, smb_telnet_db_exposed=None,
                       vpn_kev=None, kev_exposed=None, vpn_exposed=None)
        else:
            ports = {int(p) for h in attributed for p in h.get("ports") or []}
            cpes = " ".join(c for h in attributed for c in h.get("cpes") or []).lower()
            cves = {c for h in attributed for c in h.get("vulns") or []}
            tags = {t for h in attributed for t in h.get("tags") or []}
            on_kev = bool(cves & kev_ids)
            is_vpn = any(v.replace(" ", "_") in cpes or v in cpes for v in vpn) or "vpn" in tags
            vpn_kev = 0
            for h in attributed:
                hc = " ".join(h.get("cpes") or []).lower()
                if (any(v.replace(" ", "_") in hc or v in hc for v in vpn) or "vpn" in (h.get("tags") or [])) \
                        and set(h.get("vulns") or []) & kev_ids:
                    vpn_kev = 1
            ind.update(eol_software=int(bool(tags & EOL_TAGS) or hdr_eol == 1),
                       rdp_exposed=int(bool(ports & rdp)), smb_telnet_db_exposed=int(bool(ports & other)),
                       vpn_kev=vpn_kev, kev_exposed=int(on_kev), vpn_exposed=int(is_vpn))
        rows.append(ind)
    pd.DataFrame(rows).to_csv(OUT / "exposure.csv", index=False)


if __name__ == "__main__":
    steps = {"ct": ct, "resolve": resolve, "internetdb": internetdb, "kev": kev, "score": score}
    if len(sys.argv) != 3 or sys.argv[1] not in steps:
        sys.exit(__doc__)
    steps[sys.argv[1]](sys.argv[2])
