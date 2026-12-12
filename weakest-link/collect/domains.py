"""Domain discovery and confirmation.

SAM.gov frames carry an entity URL; it is used as given (after registrable-domain normalization)
and confirmed by name on the homepage. Healthcare frames carry none: candidate domains are
generated from the practice name and accepted only when the homepage shows the same name AND
the same street number + street name or the same phone number.

The only network actions are DNS resolution of candidate names, robots.txt, and ONE homepage
request per candidate domain. That same request supplies web indicators 5, 6 and 8 and the header part of indicator 7
(HTTPS availability, certificate validity, HSTS), so this step runs inside the registered
collection window. Homepage HTML is kept only in memory.

Output  data/frames/domains.csv  (frame_id, domain, method, confidence, web_* indicators).
        Rows are appended as each organization finishes; a rerun skips organizations already done.

Usage   python3 -m collect.domains data/frames/sample.csv [--workers 16]
"""
import argparse
import re
import socket
import sys
import urllib.robotparser
import pandas as pd

from common import DATA, Appender, RateLimiter, norm_name, registrable_domain, resumable_map, session

PARKED = re.compile(r"(domain (is )?for sale|buy this domain|parked free|godaddy\.com/park|sedoparking|hugedomains|dan\.com)", re.I)
PLATFORM = ("facebook.com", "yelp.com", "healthgrades.com", "zocdoc.com", "linkedin.com", "google.com",
            "wixsite.com", "squarespace.com", "business.site", "vitals.com", "webmd.com", "opencare.com")
LIMIT = RateLimiter(50)
TLDS = ("com", "net", "org", "us", "dental", "health")


def candidates(name, city):
    n = norm_name(name)
    words = [w for w in n.split() if w not in {"and", "of", "dental", "dentistry", "family", "medical"}]
    full = n.replace(" ", "")
    base = {full, "".join(words), full + city.lower().replace(" ", "")[:12]}
    if len(words) >= 2:
        base.add("".join(w[0] for w in words) + "dental")
    out = []
    for b in base:
        b = re.sub(r"[^a-z0-9]", "", b)
        if 3 <= len(b) <= 40:
            out += [f"{b}.{t}" for t in TLDS]
    return out


def resolves(domain):
    try:
        LIMIT.wait()
        socket.getaddrinfo(domain, 443)
        return True
    except OSError:
        return False


def fetch_home(s, domain):
    """One homepage request (HTTPS first; plain HTTP only if HTTPS fails).

    Returns (response, web) where web holds the web/TLS indicators read from that same request:
      web_no_https   1 if no HTTPS response with valid or invalid certificate
      web_cert_bad   1 if HTTPS answered but the certificate failed validation
      web_no_hsts    1 if the final HTTPS response lacks Strict-Transport-Security
      server_headers Server and X-Powered-By values (used for the end-of-life check, indicator 7)
    """
    import requests
    rp = urllib.robotparser.RobotFileParser()
    try:
        r = s.get(f"https://{domain}/robots.txt", timeout=10)
        rp.parse(r.text.splitlines() if r.ok else [])
        if not rp.can_fetch(s.headers["User-Agent"], f"https://{domain}/"):
            return None, {}
    except Exception:
        pass
    web = {"web_no_https": 1, "web_cert_bad": 0, "web_no_hsts": 1}
    try:
        r = s.get(f"https://{domain}/", timeout=15, allow_redirects=True)
        if r.url.startswith("https://"):
            web["web_no_https"] = 0
            web["web_no_hsts"] = int("strict-transport-security" not in {k.lower() for k in r.headers})
        web["server_headers"] = " | ".join(filter(None, [r.headers.get("Server"), r.headers.get("X-Powered-By")]))
        if r.ok and "html" in r.headers.get("content-type", ""):
            return r, web
    except requests.exceptions.SSLError:
        web.update(web_no_https=0, web_cert_bad=1)
    except Exception:
        pass
    try:
        r = s.get(f"http://{domain}/", timeout=15, allow_redirects=True)
        if r.url.startswith("https://"):
            web["web_no_https"] = 0
            web["web_no_hsts"] = int("strict-transport-security" not in {k.lower() for k in r.headers})
        web["server_headers"] = " | ".join(filter(None, [r.headers.get("Server"), r.headers.get("X-Powered-By")]))
        if r.ok and "html" in r.headers.get("content-type", ""):
            return r, web
    except Exception:
        pass
    return None, web


def confirm(row, html):
    text = re.sub(r"<[^>]+>", " ", html)
    low = norm_name(text)
    name_ok = norm_name(row["name"]) in low
    if not name_ok:
        return 0.0
    m = re.match(r"\s*(\d+)\s+(\w+)", str(row.get("addr", "")))
    addr_ok = bool(m) and re.search(rf"\b{m.group(1)}\s+{re.escape(m.group(2))}", text, re.I) is not None
    phone = row.get("phone10") or ""
    phone_ok = bool(phone) and phone in re.sub(r"\D", "", text)
    if addr_ok or phone_ok:
        return 1.0
    return 0.5   # name only


def work(row):
    s = session()
    tried = []
    if isinstance(row.get("url"), str) and row["url"]:
        tried.append((registrable_domain(row["url"]), "sam_url"))
    else:
        tried += [(d, "generated") for d in candidates(row["name"], str(row.get("city", ""))) if resolves(d)]
    for domain, method in tried:
        if not domain or domain.endswith(PLATFORM):
            continue
        r, web = fetch_home(s, domain)
        if r is None:
            continue
        final = registrable_domain(r.url)
        if final.endswith(PLATFORM) or PARKED.search(r.text[:20000]):
            continue
        conf = confirm(row, r.text)
        # SAM URLs are self-reported by the entity: accept on name match; generated ones need address/phone
        if (method == "sam_url" and conf >= 0.5) or conf == 1.0:
            return {"frame_id": row["frame_id"], "domain": final, "method": method, "confidence": conf,
                    "fetched_at": pd.Timestamp.now("UTC").isoformat(), **web}
    return {"frame_id": row["frame_id"], "domain": "", "method": "none", "confidence": 0.0}


COLUMNS = ["frame_id", "domain", "method", "confidence", "fetched_at",
           "web_no_https", "web_cert_bad", "web_no_hsts", "server_headers"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--out", default=str(DATA / "frames" / "domains.csv"))
    a = ap.parse_args()
    df = pd.read_csv(a.sample, dtype=str).fillna("")
    resumable_map(work, df.to_dict("records"), Appender(a.out, COLUMNS, "frame_id"), lambda r: r["frame_id"], a.workers)
    out = pd.read_csv(a.out, dtype=str)
    print(out["method"].value_counts().to_string(), file=sys.stderr)


if __name__ == "__main__":
    main()
