"""Exposure and software indicators from third-party data only (no contact with any host).

Steps
  ct       Subdomains per domain from Certificate Transparency (crt.sh).
  resolve  A records for those subdomains (public DNS) -> candidate IPs per organization.
  censys   Censys Platform API host lookups (research access token in CENSYS_TOKEN,
           optional CENSYS_ORG_ID) for each candidate IP.
  kev      CISA KEV catalog; NVD CPE match for exposed software when Censys gives no CVE list.
  score    IP attribution rules + indicators 7, 9, 10, 11, 12 per organization.

Outputs  data/posture/ct_subdomains.csv, ips.csv, censys_hosts.jsonl, exposure.csv

Usage    python3 -m collect.exposure ct|resolve|censys|kev|score data/frames/sample.csv
"""
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from collect.dnsq import canary, q
from common import CFG, DATA, RateLimiter, session

OUT = DATA / "posture"
OUT.mkdir(parents=True, exist_ok=True)
P = CFG["posture"]
CT_LIMIT = RateLimiter(1)        # crt.sh is a shared community service
CENSYS_LIMIT = RateLimiter(5)
NVD_LIMIT = RateLimiter(0.15 if not os.environ.get("NVD_API_KEY") else 1.5)


def ct(sample):
    s = session()
    rows = []
    for d in pd.read_csv(sample, dtype=str)["domain"].dropna().unique():
        CT_LIMIT.wait()
        for attempt in range(3):
            try:
                r = s.get("https://crt.sh/", params={"q": f"%.{d}", "output": "json"}, timeout=60)
                names = {n.strip().lower().lstrip("*.") for e in r.json() for n in e["name_value"].split("\n")}
                break
            except Exception:
                names = set()
                time.sleep(5)
        names = {n for n in names if n.endswith(d)} | {d, "www." + d}
        rows += [{"domain": d, "name": n} for n in sorted(names)][:200]   # cap per organization
    pd.DataFrame(rows).to_csv(OUT / "ct_subdomains.csv", index=False)


def _a(name):
    return [ip for ip in (q(name, "A") or []) if ip.count(".") == 3]


def resolve(sample):
    canary()
    sub = pd.read_csv(OUT / "ct_subdomains.csv", dtype=str)
    dns_ = pd.read_csv(OUT / "dns.csv", dtype=str).set_index("domain")
    with ThreadPoolExecutor(32) as ex:
        ips = list(ex.map(_a, sub["name"]))
    rows = [{"domain": d, "name": n, "ip": ip, "source": "ct"} for d, n, l in zip(sub["domain"], sub["name"], ips) for ip in l]
    for d, r in dns_.iterrows():
        for ip in str(r.get("a_records", "")).split(";"):
            if ip:
                rows.append({"domain": d, "name": d, "ip": ip, "source": "a"})
        for mx in str(r.get("mx_hosts", "")).split(";"):
            if mx and mx.endswith(d):            # self-hosted mail only
                rows += [{"domain": d, "name": mx, "ip": ip, "source": "mx"} for ip in _a(mx)]
    pd.DataFrame(rows).drop_duplicates(["domain", "ip"]).to_csv(OUT / "ips.csv", index=False)


def censys(sample):
    tok = os.environ.get("CENSYS_TOKEN") or sys.exit("Set CENSYS_TOKEN (Censys research access).")
    s = session()
    s.headers["Authorization"] = f"Bearer {tok}"
    if os.environ.get("CENSYS_ORG_ID"):
        s.headers["X-Organization-ID"] = os.environ["CENSYS_ORG_ID"]
    done = set()
    path = OUT / "censys_hosts.jsonl"
    if path.exists():
        done = {json.loads(l)["ip"] for l in path.open()}
    ips = sorted(set(pd.read_csv(OUT / "ips.csv", dtype=str)["ip"]) - done)
    with path.open("a") as fh:
        for ip in ips:
            CENSYS_LIMIT.wait()
            r = s.get(f"https://api.platform.censys.io/v3/global/asset/host/{ip}", timeout=60)
            if r.status_code == 429:
                time.sleep(30)
                r = s.get(f"https://api.platform.censys.io/v3/global/asset/host/{ip}", timeout=60)
            body = r.json() if r.ok else {}
            fh.write(json.dumps({"ip": ip, "status": r.status_code, "host": body.get("result", {}).get("resource", body)}) + "\n")


def kev(_sample=None):
    s = session()
    r = s.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=60)
    r.raise_for_status()
    (OUT / "kev.json").write_text(r.text)
    kev_ids = {v["cveID"] for v in r.json()["vulnerabilities"]}
    cpes = set()
    if not (OUT / "censys_hosts.jsonl").exists():
        print("KEV catalog saved; run the censys step before CPE matching.", file=sys.stderr)
        return
    for line in (OUT / "censys_hosts.jsonl").open():
        for svc in _services(json.loads(line)["host"]):
            cpes |= {c for c in _cpes(svc) if _has_version(c)}
    cache_path = OUT / "nvd_cpe_cves.json"
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    hdr = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    for c in sorted(cpes - set(cache)):
        NVD_LIMIT.wait()
        try:
            rr = s.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                       params={"cpeName": c, "isVulnerable": ""}, headers=hdr, timeout=60)
            cache[c] = [v["cve"]["id"] for v in rr.json().get("vulnerabilities", [])] if rr.ok else None
        except Exception:
            cache[c] = None
        cache_path.write_text(json.dumps(cache))
    kev_cpe = {c: sorted(set(v or []) & kev_ids) for c, v in cache.items()}
    (OUT / "kev_cpe.json").write_text(json.dumps(kev_cpe))


# ---------- parsing helpers (defensive: field names differ across Censys API versions) ----------

def _services(host):
    return host.get("services") or []


def _cpes(svc):
    out = []
    for sw in svc.get("software") or []:
        if sw.get("cpe"):
            out.append(sw["cpe"])
    return out


def _has_version(cpe):
    parts = cpe.split(":")
    return len(parts) > 5 and parts[5] not in ("*", "-", "")


def _sw_text(svc):
    return " ".join(f"{sw.get('vendor', '')} {sw.get('product', '')}" for sw in svc.get("software") or []).lower()


def _tls_versions(svc):
    blob = json.dumps(svc.get("tls") or {}).lower()
    return {v for v in ("tlsv1.0", "tlsv1_0", "tls 1.0", "tlsv1.1", "tlsv1_1", "tls 1.1", "tlsv1\"") if v in blob}


def _cves(svc):
    blob = json.dumps(svc)
    return set(re.findall(r"CVE-\d{4}-\d{4,7}", blob))


def _names_on_ip(host):
    names = set()
    for k in ("dns", "reverse_dns"):
        v = host.get(k) or {}
        names |= set(v.get("names") or []) | set((v.get("reverse_dns") or {}).get("names") or [])
    return names


def _asn(host):
    a = host.get("autonomous_system") or {}
    return a.get("asn")


def score(sample):
    ips = pd.read_csv(OUT / "ips.csv", dtype=str)
    kev_ids = {v["cveID"] for v in json.loads((OUT / "kev.json").read_text())["vulnerabilities"]}
    kev_cpe = json.loads((OUT / "kev_cpe.json").read_text()) if (OUT / "kev_cpe.json").exists() else {}
    hosts = {}
    for line in (OUT / "censys_hosts.jsonl").open():
        j = json.loads(line)
        hosts[j["ip"]] = j["host"] if j["status"] == 200 else None
    cdn = set(P["cdn_cloud_asn"])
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
            if _asn(h) in cdn:
                web_class += ["cdn_cloud"] if ip in web_ips else []
                continue
            foreign = {n for n in _names_on_ip(h) if not n.lower().endswith(d)}
            if len(foreign) > P["shared_host_domain_threshold"]:
                web_class += ["shared"] if ip in web_ips else []
                continue
            web_class += ["dedicated"] if ip in web_ips else []
            attributed.append(h)
        hosting = next((c for c in ("dedicated", "shared", "cdn_cloud") if c in web_class), "unknown")
        ind = {"domain": d, "n_ips_observed": observed, "n_ips_attributed": len(attributed),
               "no_attributable_ip": int(len(attributed) == 0), "hosting_type": hosting}
        tls_old = rdp_x = oth_x = vpn_x = vpn_kev = kev_x = 0
        for h in attributed:
            for svc in _services(h):
                port = int(svc.get("port") or 0)
                proto = str(svc.get("protocol") or svc.get("service_name") or "").upper()
                sw = _sw_text(svc)
                if _tls_versions(svc):
                    tls_old = 1
                if port in rdp or proto == "RDP":
                    rdp_x = 1
                if port in other or proto in ("SMB", "TELNET", "MYSQL", "MSSQL", "POSTGRES", "MONGODB", "REDIS", "ELASTICSEARCH"):
                    oth_x = 1
                cves = _cves(svc) | {c for cpe in _cpes(svc) for c in kev_cpe.get(cpe, [])}
                on_kev = bool(cves & kev_ids)
                is_vpn = any(v in sw for v in vpn)
                vpn_x |= int(is_vpn)
                vpn_kev |= int(is_vpn and on_kev)
                kev_x |= int(on_kev)
        if observed == 0:
            ind.update(tls_old=None, rdp_exposed=None, smb_telnet_db_exposed=None, vpn_kev=None, kev_exposed=None, vpn_exposed=None)
        else:
            ind.update(tls_old=tls_old, rdp_exposed=rdp_x, smb_telnet_db_exposed=oth_x, vpn_kev=vpn_kev,
                       kev_exposed=kev_x, vpn_exposed=vpn_x)
        rows.append(ind)
    pd.DataFrame(rows).to_csv(OUT / "exposure.csv", index=False)


if __name__ == "__main__":
    steps = {"ct": ct, "resolve": resolve, "censys": censys, "kev": kev, "score": score}
    if len(sys.argv) != 3 or sys.argv[1] not in steps:
        sys.exit(__doc__)
    steps[sys.argv[1]](sys.argv[2])
