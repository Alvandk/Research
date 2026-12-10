#!/usr/bin/env python3
"""
Weekly collection for "Who Hosts the Agents?"

Run once a week on the same day. Free, keyless, non-commercial sources only:
  - Shodan InternetDB  (https://internetdb.shodan.io/{ip})   open ports and tags, updated weekly
  - RIPEstat Data API  (https://stat.ripe.net/data/...)        ASN, prefix, geolocation, announced space

Inputs:
  seeds.csv   ip, source, reported_date
              source = FBI, CISA, Talos, Netlas, ... (one row per IP; keep the earliest report)

Outputs (append mode, in out_dir):
  hosts.csv        snapshot_date, ip, asn, host_country, framework, deployment_key, ai_gateway, exposed, ports
  asn_seen.csv     every ASN observed (feed this into ownership tracing -> owners.csv)
  baseline.csv     only with --ripe-baseline. The study baseline comes from prepare_reference.py (whole routed internet).

Usage:
  python3 collect.py seeds.csv out_dir [--date YYYY-MM-DD] [--sleep 1.0] [--workers 4]
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

UA = "CMurk-research/1.0 (non-commercial; contact alvand@cmurk.org)"
AI_GATEWAY_PORTS = {8317, 3000, 4000}   # adjust to the published gateway indicators before the first run


def get_json(url, retries=3, sleep=1.0, timeout=8):
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None          # InternetDB: no data for this IP = not exposed this week
            if e.code == 429:
                time.sleep(sleep * (i + 2))
                continue
            if i == retries - 1:
                return {"_error": e.code}
        except Exception as e:
            if i == retries - 1:
                return {"_error": str(e)[:40]}
        time.sleep(sleep)
    return {"_error": "retries"}


def internetdb(ip):
    return get_json(f"https://internetdb.shodan.io/{ip}")


def ripe_network(ip):
    d = get_json(f"https://stat.ripe.net/data/network-info/data.json?resource={ip}")
    if not d or "_error" in d:
        return None, None
    data = d.get("data", {})
    asns = data.get("asns") or []
    return (str(asns[0]) if asns else None), data.get("prefix")


def ripe_country(ip):
    d = get_json(f"https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={ip}")
    try:
        return d["data"]["located_resources"][0]["locations"][0]["country"]
    except Exception:
        return ""


def ripe_announced_v4(asn):
    d = get_json(f"https://stat.ripe.net/data/routing-status/data.json?resource=AS{asn}")
    try:
        return int(d["data"]["announced_space"]["v4"]["ips"])
    except Exception:
        return 0


def load_cache(path):
    if not os.path.exists(path):
        return {}
    with open(path) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("seeds")
    ap.add_argument("out_dir")
    ap.add_argument("--date", default=dt.date.today().isoformat())
    ap.add_argument("--sleep", type=float, default=1.0, help="seconds each worker waits between IPs")
    ap.add_argument("--no-baseline", action="store_true", help="(default; kept for compatibility)")
    ap.add_argument("--ripe-baseline", action="store_true",
                    help="also write a RIPEstat baseline for seen ASNs (slow); default is prepare_reference.py")
    ap.add_argument("--workers", type=int, default=1, help="parallel lookups (keep at 4 or below)")
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)

    cache_path = os.path.join(a.out_dir, "network_cache.json")
    cache = load_cache(cache_path)          # ip -> [asn, prefix, country]; network data rarely changes

    with open(a.seeds) as f:
        seeds = list(csv.DictReader(f))

    hosts_path = os.path.join(a.out_dir, "hosts.csv")
    new_file = not os.path.exists(hosts_path)
    seen_asns = set()
    exposed_n = 0

    def check(s):
        ip = s["ip"].strip()
        if ip not in cache:
            asn, prefix = ripe_network(ip)
            cache[ip] = [asn, prefix, ripe_country(ip)]
        asn, prefix, country = cache[ip]
        db = internetdb(ip)
        if db and "_error" in db:
            return ip, asn, prefix, country, None, s.get("source", "")   # lookup failed: unknown this week
        ports = sorted(db.get("ports", [])) if db else []
        time.sleep(a.sleep)
        return ip, asn, prefix, country, ports, s.get("source", "")

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        results = []
        for i, r in enumerate(ex.map(check, seeds), 1):
            results.append(r)
            if i % 200 == 0:
                print(f"{i}/{len(seeds)} checked", flush=True)

    with open(hosts_path, "a", newline="") as hf:
        w = csv.writer(hf)
        if new_file:
            w.writerow(["snapshot_date", "ip", "asn", "host_country", "framework",
                        "deployment_key", "ai_gateway", "exposed", "ports"])
        errors = 0
        for ip, asn, prefix, country, ports, src in results:
            if ports is None:
                errors += 1
                w.writerow([a.date, ip, asn or "", country, src, "", 0, "", ""])
                continue
            exposed = 1 if ports else 0
            exposed_n += exposed
            # identical open-port sets inside the same prefix are treated as one deployment
            dkey = hashlib.sha1(f"{prefix}|{ports}".encode()).hexdigest()[:12]
            gw = int(bool(set(ports) & AI_GATEWAY_PORTS))
            w.writerow([a.date, ip, asn or "", country, src, dkey, gw, exposed, " ".join(map(str, ports))])
            if asn:
                seen_asns.add(asn)

    with open(cache_path, "w") as cf:
        json.dump(cache, cf)

    # ASN list for ownership tracing
    asn_path = os.path.join(a.out_dir, "asn_seen.csv")
    old = set()
    if os.path.exists(asn_path):
        with open(asn_path) as f:
            old = {r["asn"] for r in csv.DictReader(f)}
    with open(asn_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["asn"])
        for x in sorted(old | seen_asns, key=lambda v: int(v)):
            w.writerow([x])

    # Baseline: announced IPv4 space per ASN (refreshed for new ASNs only)
    if not a.ripe_baseline:
        print(f"{a.date}: {len(seeds)} IPs checked, {exposed_n} exposed, {errors} lookup errors, {len(old | seen_asns)} ASNs")
        return
    base_path = os.path.join(a.out_dir, "baseline.csv")
    base = {}
    if os.path.exists(base_path):
        with open(base_path) as f:
            base = {r["asn"]: r["web_hosts"] for r in csv.DictReader(f)}
    if a.ripe_baseline:
        for x in (old | seen_asns) - set(base):
            base[x] = ripe_announced_v4(x)
            time.sleep(a.sleep)
    with open(base_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["asn", "web_hosts"])
        for k, v in base.items():
            w.writerow([k, v])

    print(f"{a.date}: {len(seeds)} IPs checked, {exposed_n} exposed, {len(old | seen_asns)} ASNs")


if __name__ == "__main__":
    main()
