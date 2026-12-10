#!/usr/bin/env python3
"""
Discovery for "Who Hosts the Agents?" -- finds attack hosts that were never publicly reported.

Run once at the start, then monthly. Weekly tracking of everything found stays in collect.py.

Sources (each is optional; a source without its key is skipped):
  Shodan      host lookups + search API      SHODAN_API_KEY      Membership ($49 one-time) or academic upgrade
  Censys      Platform search API            CENSYS_API_TOKEN    free tier (100 credits/month) or research access
                                             CENSYS_ORG_ID       optional
  crt.sh      certificate transparency       no key              free
  ThreatFox   abuse.ch community IOCs         THREATFOX_AUTH_KEY  free account

Steps:
  fingerprint  Look up seed IPs in Shodan and count the features they share
               (HTML hash, favicon hash, JARM, certificate, title, hostnames).
               Writes fingerprints.csv and a draft queries.txt. REVIEW queries.txt by hand:
               delete anything generic (default web-server pages, common CDN certificates).
  search       Run the reviewed queries.txt on Shodan and Censys.
  crtsh        Find sibling domains of seed hostnames in certificate-transparency logs, resolve them to IPs.
  threatfox    Pull community-reported IPs for the tags in --tags.
  merge        Score candidates and write seeds_merged.csv for collect.py.

Confirmation rule (a candidate becomes a study host only if score >= 2):
  +1 for each distinct seed fingerprint feature it matches
  +1 if two or more independent methods (shodan, censys, crtsh) found it
  ThreatFox IPs are reported IOCs, not discoveries; they enter with source=ThreatFox.

Usage:
  python3 discover.py fingerprint seeds.csv disc/ [--sample 300] [--min-seeds 5]
  python3 discover.py search      seeds.csv disc/ [--max-pages 5]
  python3 discover.py crtsh       seeds.csv disc/
  python3 discover.py threatfox   seeds.csv disc/ --tags ARTEX
  python3 discover.py merge       seeds.csv disc/

Rules: database lookups and DNS resolution only. Never connect to, scan or log in to a candidate host.
"""
import argparse
import collections
import csv
import datetime as dt
import ipaddress
import json
import os
import random
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "CMurk-research/1.0 (non-commercial; contact alvand@cmurk.org)"
TODAY = dt.date.today().isoformat()


# ---------- helpers ----------

def http(url, data=None, headers=None, retries=3, sleep=2.0):
    h = {"User-Agent": UA}
    h.update(headers or {})
    body = json.dumps(data).encode() if data is not None else None
    if body is not None:
        h.setdefault("Content-Type", "application/json")
    for i in range(retries):
        try:
            req = urllib.request.Request(url, data=body, headers=h)
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode() or "null")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code in (429, 502, 503):
                time.sleep(sleep * (i + 2))
                continue
            if i == retries - 1:
                print(f"  HTTP {e.code} on {url.split('?')[0]}")
                return None
        except Exception as e:
            if i == retries - 1:
                print(f"  error on {url.split('?')[0]}: {e}")
                return None
        time.sleep(sleep)
    return None


def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and a.is_global
    except ValueError:
        return False


def load_seeds(path):
    with open(path) as f:
        return [r for r in csv.DictReader(f) if r.get("ip")]


def append_candidates(out, rows):
    path = os.path.join(out, "candidates_raw.csv")
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["date", "ip", "method", "query", "features"])
        for r in rows:
            w.writerow([TODAY] + r)
    print(f"  {len(rows)} candidate rows written")


def banner_features(b):
    """Features from one Shodan banner (host lookup or search match)."""
    out = {}
    http_ = b.get("http") or {}
    ssl = b.get("ssl") or {}
    if http_.get("html_hash") not in (None, 0):
        out["http.html_hash"] = str(http_["html_hash"])
    fav = (http_.get("favicon") or {}).get("hash")
    if fav not in (None, 0):
        out["http.favicon.hash"] = str(fav)
    if http_.get("title"):
        out["http.title"] = http_["title"].strip()[:120]
    if ssl.get("jarm") and set(ssl["jarm"]) != {"0"}:
        out["ssl.jarm"] = ssl["jarm"]
    fp = ((ssl.get("cert") or {}).get("fingerprint") or {}).get("sha256")
    if fp:
        out["ssl.cert.fingerprint"] = fp
    return out


# ---------- fingerprint ----------

def cmd_fingerprint(a, seeds):
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        print("SHODAN_API_KEY not set; fingerprinting needs Shodan host lookups.")
        return
    ips = [s["ip"].strip() for s in seeds if is_public(s["ip"].strip())]
    random.seed(42)
    sample = random.sample(ips, min(a.sample, len(ips)))
    counts = collections.defaultdict(set)      # (feature, value) -> seed IPs
    hostnames = collections.defaultdict(set)   # domain -> seed IPs
    for i, ip in enumerate(sample, 1):
        d = http(f"https://api.shodan.io/shodan/host/{ip}?key={key}")
        if d:
            for b in d.get("data", []):
                for f, v in banner_features(b).items():
                    counts[(f, v)].add(ip)
            for h in d.get("domains", []) + d.get("hostnames", []):
                hostnames[h.lower()].add(ip)
        if i % 50 == 0:
            print(f"  {i}/{len(sample)} seeds looked up")
        time.sleep(1.1)

    rows = sorted(((f, v, len(s)) for (f, v), s in counts.items()), key=lambda r: -r[2])
    with open(os.path.join(a.out, "fingerprints.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["feature", "value", "seed_count", "seed_share"])
        for f, v, n in rows:
            w.writerow([f, v, n, round(n / len(sample), 4)])
    with open(os.path.join(a.out, "seed_hostnames.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["hostname", "seed_count"])
        for h, s in sorted(hostnames.items(), key=lambda kv: -len(kv[1])):
            w.writerow([h, len(s)])

    q = [r for r in rows if r[2] >= a.min_seeds]
    with open(os.path.join(a.out, "queries.txt"), "w") as fh:
        fh.write("# engine<TAB>query. Review by hand; delete generic fingerprints before running 'search'.\n")
        fh.write("# Censys lines are drafts: rewrite in CenQL syntax before use.\n")
        for f, v, n in q:
            val = f'"{v}"' if f == "http.title" else v
            fh.write(f"shodan\t{f}:{val}\t# {n} seeds\n")
        for f, v, n in q:
            if f == "ssl.cert.fingerprint":
                fh.write(f"censys\thost.services.cert.fingerprint_sha256={v}\t# {n} seeds\n")
            elif f == "ssl.jarm":
                fh.write(f"censys\thost.services.jarm.fingerprint={v}\t# {n} seeds\n")
    print(f"{len(sample)} seeds fingerprinted; {len(q)} shared features -> queries.txt (review before 'search')")


# ---------- search ----------

def find_key(obj, key):
    """Yield every value stored under `key` anywhere in a JSON object."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                yield v
            yield from find_key(v, key)
    elif isinstance(obj, list):
        for x in obj:
            yield from find_key(x, key)


def shodan_search(q, key, max_pages):
    rows = []
    for page in range(1, max_pages + 1):
        url = "https://api.shodan.io/shodan/host/search?" + urllib.parse.urlencode(
            {"key": key, "query": q, "page": page})
        d = http(url)
        if not d or not d.get("matches"):
            break
        for m in d["matches"]:
            feats = banner_features(m)
            rows.append([m.get("ip_str", ""), "shodan", q, json.dumps(feats)])
        if page * 100 >= d.get("total", 0):
            break
        time.sleep(1.1)
    return rows


def censys_search(q, token, org, max_pages):
    rows, tok = [], ""
    url = "https://api.platform.censys.io/v3/global/search/query"
    if org:
        url += "?" + urllib.parse.urlencode({"organization_id": org})
    for _ in range(max_pages):
        body = {"query": q, "page_size": 100}
        if tok:
            body["page_token"] = tok
        d = http(url, data=body, headers={"Authorization": f"Bearer {token}"})
        if not d:
            break
        ips = {v for v in find_key(d, "ip") if isinstance(v, str) and is_public(v)}
        rows += [[ip, "censys", q, "{}"] for ip in sorted(ips)]
        tok = next((v for v in find_key(d, "next_page_token") if v), "")
        if not tok or not ips:
            break
        time.sleep(1.0)
    return rows


def cmd_search(a, seeds):
    qpath = os.path.join(a.out, "queries.txt")
    if not os.path.exists(qpath):
        print("queries.txt missing; run 'fingerprint' first or write it by hand.")
        return
    skey = os.environ.get("SHODAN_API_KEY")
    ctok = os.environ.get("CENSYS_API_TOKEN")
    corg = os.environ.get("CENSYS_ORG_ID")
    rows = []
    for line in open(qpath):
        line = line.split("\t#")[0].strip()
        if not line or line.startswith("#") or "\t" not in line:
            continue
        engine, q = line.split("\t", 1)
        if engine == "shodan" and skey:
            print(f"shodan: {q}")
            rows += shodan_search(q, skey, a.max_pages)
        elif engine == "censys" and ctok:
            print(f"censys: {q}")
            rows += censys_search(q, ctok, corg, a.max_pages)
        else:
            print(f"skipped ({engine} key not set): {q}")
    append_candidates(a.out, [r for r in rows if is_public(r[0])])


# ---------- crt.sh ----------

def registered_domain(h):
    parts = h.strip(".").split(".")
    two_level = {"co.uk", "com.au", "co.jp", "com.cn", "com.hk", "co.kr", "com.br", "co.nz"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_level:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def cmd_crtsh(a, seeds):
    hn_path = os.path.join(a.out, "seed_hostnames.csv")
    extra = os.path.join(a.out, "domains.txt")        # optional: domains named in FBI/Talos reports
    domains = set()
    if os.path.exists(hn_path):
        with open(hn_path) as f:
            domains |= {registered_domain(r["hostname"]) for r in csv.DictReader(f)}
    if os.path.exists(extra):
        domains |= {registered_domain(l.strip()) for l in open(extra) if l.strip() and not l.startswith("#")}
    # drop big shared platforms; their certificates say nothing about the operator
    shared = {"amazonaws.com", "cloudfront.net", "azurewebsites.net", "googleusercontent.com",
              "cloudflare.net", "herokuapp.com", "vercel.app", "netlify.app", "github.io",
              "ngrok.io", "ngrok-free.app", "trycloudflare.com", "linode.com", "vultr.com",
              "your-server.de", "contaboserver.net", "ovh.net", "digitaloceanspaces.com"}
    domains = sorted(d for d in domains if d and d not in shared)
    print(f"{len(domains)} registered domains to check in crt.sh")
    rows = []
    for d in domains:
        res = http("https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{d}", "output": "json"}))
        names = set()
        for c in res or []:
            for n in str(c.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(d):
                    names.add(n)
        for n in sorted(names)[:500]:
            try:
                ips = {ai[4][0] for ai in socket.getaddrinfo(n, None, socket.AF_INET)}
            except OSError:
                continue
            rows += [[ip, "crtsh", n, "{}"] for ip in ips if is_public(ip)]
        time.sleep(3.0)          # crt.sh is a shared free service; keep it gentle
    append_candidates(a.out, rows)


# ---------- ThreatFox ----------

def cmd_threatfox(a, seeds):
    key = os.environ.get("THREATFOX_AUTH_KEY")
    if not key:
        print("THREATFOX_AUTH_KEY not set; skipping.")
        return
    rows = []
    for tag in a.tags:
        d = http("https://threatfox-api.abuse.ch/api/v1/", data={"query": "taginfo", "tag": tag, "limit": 1000},
                 headers={"Auth-Key": key})
        for ioc in (d or {}).get("data") or []:
            if not isinstance(ioc, dict) or ioc.get("ioc_type") not in ("ip:port", "ip"):
                continue
            ip = ioc["ioc"].split(":")[0]
            if is_public(ip):
                rows.append([ip, "threatfox", tag, "{}"])
        time.sleep(1.0)
    append_candidates(a.out, rows)


# ---------- merge ----------

def cmd_merge(a, seeds):
    raw = os.path.join(a.out, "candidates_raw.csv")
    if not os.path.exists(raw):
        print("No candidates yet.")
        return
    fp = set()
    fpath = os.path.join(a.out, "fingerprints.csv")
    if os.path.exists(fpath):
        with open(fpath) as f:
            fp = {(r["feature"], r["value"]) for r in csv.DictReader(f) if int(r["seed_count"]) >= a.min_seeds}
    known = {s["ip"].strip() for s in seeds}
    cand = collections.defaultdict(lambda: {"methods": set(), "feats": set(), "first": None})
    with open(raw) as f:
        for r in csv.DictReader(f):
            c = cand[r["ip"]]
            c["methods"].add(r["method"])
            c["first"] = min(filter(None, [c["first"], r["date"]]))
            for k, v in json.loads(r["features"] or "{}").items():
                if (k, v) in fp:
                    c["feats"].add(k)
            if r["method"] == "censys":
                # Censys rows carry no banner; the query itself is the matched feature
                q = r["query"]
                if "cert.fingerprint" in q:
                    c["feats"].add("ssl.cert.fingerprint")
                elif "jarm" in q:
                    c["feats"].add("ssl.jarm")

    out_rows, merged = [], [dict(s) for s in seeds]
    stats = collections.Counter()
    for ip, c in sorted(cand.items()):
        if ip in known:
            stats["already_seed"] += 1
            continue
        disc_methods = c["methods"] - {"threatfox"}
        score = len(c["feats"]) + (1 if len(disc_methods) >= 2 else 0)
        if "threatfox" in c["methods"]:
            source, confirmed = "ThreatFox", True
        else:
            source = "disc-" + "+".join(sorted(disc_methods))
            confirmed = score >= 2
        stats["confirmed" if confirmed else "rejected"] += 1
        out_rows.append([ip, "+".join(sorted(c["methods"])), "+".join(sorted(c["feats"])),
                         score, int(confirmed), source])
        if confirmed:
            merged.append({"ip": ip, "source": source, "reported_date": c["first"]})

    with open(os.path.join(a.out, "candidates_scored.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "methods", "features_matched", "score", "confirmed", "source"])
        w.writerows(out_rows)
    with open(os.path.join(a.out, "seeds_merged.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["ip", "source", "reported_date"], extrasaction="ignore")
        w.writeheader()
        w.writerows(merged)
    print(f"seeds: {len(seeds)} | already seeds: {stats['already_seed']} | "
          f"confirmed new: {stats['confirmed']} | rejected: {stats['rejected']} -> seeds_merged.csv")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["fingerprint", "search", "crtsh", "threatfox", "merge"])
    ap.add_argument("seeds")
    ap.add_argument("out")
    ap.add_argument("--sample", type=int, default=300, help="seed IPs to fingerprint")
    ap.add_argument("--min-seeds", type=int, default=5, help="feature must appear on this many seeds")
    ap.add_argument("--max-pages", type=int, default=5, help="result pages per query (100 per page)")
    ap.add_argument("--tags", nargs="*", default=[], help="ThreatFox tags")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    seeds = load_seeds(a.seeds)
    {"fingerprint": cmd_fingerprint, "search": cmd_search, "crtsh": cmd_crtsh,
     "threatfox": cmd_threatfox, "merge": cmd_merge}[a.step](a, seeds)


if __name__ == "__main__":
    main()
