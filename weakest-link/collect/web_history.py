"""Historical web posture at each case-control index date, from public archives (no contact with the organization).

For each (domain, index_date) the latest homepage capture at or before the index date, and no more than
`hist_snapshot_max_days_before` days before it, is taken from the Internet Archive Wayback Machine, or from
Common Crawl when Wayback has none. Certificate history comes from Certificate Transparency (crt.sh).

Historical indicators (the web subscore of the PWI):
  web_no_https   1 if captures in the window exist only over http://; 0 if any https:// capture exists
  web_cert_bad   1 if HTTPS was in use but no CT-logged certificate covering the host was valid on the index date
  eol_software   1 if the archived Server / X-Powered-By headers name a version past end of life on the index date
  web_no_hsts    1 if the archived HTTPS response carried no Strict-Transport-Security header

Before any lookup, a canary checks that archived original headers are readable (Wayback prefixes them
with x-archive-orig-); the run stops if they are not.

Output  data/posture/history.csv
Usage   python3 -m collect.web_history data/analysis/matched_sets.csv
"""
import gzip
import io
import json
import sys
import time
from datetime import date, datetime, timedelta

import pandas as pd

from collect.eol import check as eol_check
from common import CFG, DATA, RateLimiter, session

OUT = DATA / "posture"
MAXD = CFG["posture"]["hist_snapshot_max_days_before"]
WB = RateLimiter(1)
CC = RateLimiter(1)
CT = RateLimiter(1)
S = None
CANARY = ("www.cisa.gov", date(2024, 6, 1))   # federal site with HSTS throughout 2024


def sess():
    global S
    S = S or session()
    return S


def _get(url, limiter, **kw):
    for attempt in range(4):
        limiter.wait()
        try:
            r = sess().get(url, timeout=60, **kw)
            if r.status_code in (429, 503):
                time.sleep(20 * (attempt + 1))
                continue
            return r
        except Exception:
            time.sleep(5 * (attempt + 1))
    return None


# ---------------- Wayback ----------------

def wayback_captures(host, start, end):
    r = _get("https://web.archive.org/cdx/search/cdx", WB, params={
        "url": host + "/", "from": start.strftime("%Y%m%d"), "to": end.strftime("%Y%m%d"),
        "output": "json", "fl": "timestamp,original,statuscode", "filter": "statuscode:200"})
    if r is None or not r.ok or not r.text.strip():
        return []
    rows = r.json()
    return [dict(zip(rows[0], x)) for x in rows[1:]]


def wayback_headers(ts, original):
    r = _get(f"https://web.archive.org/web/{ts}id_/{original}", WB, stream=True, allow_redirects=False)
    if r is None:
        return None
    h = {k.lower(): v for k, v in r.headers.items()}
    r.close()
    return {k[len("x-archive-orig-"):]: v for k, v in h.items() if k.startswith("x-archive-orig-")}


# ---------------- Common Crawl ----------------

_CRAWLS = None


def crawls():
    global _CRAWLS
    if _CRAWLS is None:
        r = _get("https://index.commoncrawl.org/collinfo.json", CC)
        _CRAWLS = r.json() if r is not None and r.ok else []
    return _CRAWLS


def commoncrawl_capture(host, start, end):
    """Latest Common Crawl capture of the homepage in [start, end]: (date, url, http headers dict) or None."""
    for c in crawls():                      # newest first
        try:
            cdate = datetime.strptime(c["id"][8:12] + "-" + c["id"][13:15] + "-1", "%Y-%W-%w").date()
        except ValueError:
            continue
        if not (start - timedelta(days=7) <= cdate <= end):
            continue
        r = _get(c["cdx-api"], CC, params={"url": host + "/", "output": "json"})
        if r is None or not r.ok:
            continue
        recs = [json.loads(line) for line in r.text.splitlines() if line.strip()]
        recs = [x for x in recs if x.get("status") == "200" and start.strftime("%Y%m%d") <= x["timestamp"][:8] <= end.strftime("%Y%m%d")]
        if not recs:
            continue
        x = max(recs, key=lambda y: y["timestamp"])
        off, ln = int(x["offset"]), int(x["length"])
        w = _get(f"https://data.commoncrawl.org/{x['filename']}", CC, headers={"Range": f"bytes={off}-{off + ln - 1}"})
        if w is None or w.status_code not in (200, 206):
            continue
        raw = gzip.GzipFile(fileobj=io.BytesIO(w.content)).read().decode("latin-1", "replace")
        parts = raw.split("\r\n\r\n")
        http = parts[1] if len(parts) > 1 else ""
        hdr = {}
        for line in http.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdr[k.strip().lower()] = v.strip()
        return datetime.strptime(x["timestamp"][:8], "%Y%m%d").date(), x["url"], hdr
    return None


# ---------------- Certificate Transparency ----------------

def ct_valid_on(domain, on, hosts):
    r = _get("https://crt.sh/", CT, params={"q": domain, "output": "json"})
    try:
        certs = r.json() if r is not None and r.ok else None
    except ValueError:
        certs = None
    if certs is None:
        return None
    for c in certs:
        names = {n.strip().lower() for n in c.get("name_value", "").split("\n")}
        covers = any(h in names or ("*." + h.split(".", 1)[1]) in names for h in hosts)
        try:
            nb, na = date.fromisoformat(c["not_before"][:10]), date.fromisoformat(c["not_after"][:10])
        except (KeyError, ValueError):
            continue
        if covers and nb <= on <= na:
            return True
    return False


# ---------------- per (domain, index date) ----------------

def measure(domain, idx):
    end = date.fromisoformat(idx)
    start = end - timedelta(days=MAXD)
    hosts = [domain, "www." + domain]
    caps = [c for h in hosts for c in wayback_captures(h, start, end)]
    row = {"domain": domain, "index_date": idx, "source": None, "snapshot_date": None,
           "web_no_https": None, "web_cert_bad": None, "eol_software": None, "web_no_hsts": None}
    hdr, https_any = None, None
    if caps:
        row["source"] = "wayback"
        https_caps = [c for c in caps if c["original"].lower().startswith("https://")]
        https_any = bool(https_caps)
        best = max(https_caps or caps, key=lambda c: c["timestamp"])
        row["snapshot_date"] = datetime.strptime(best["timestamp"][:8], "%Y%m%d").date().isoformat()
        hdr = wayback_headers(best["timestamp"], best["original"])
    else:
        cc = None
        for h in hosts:
            cc = cc or commoncrawl_capture(h, start, end)
        if cc:
            row["source"] = "commoncrawl"
            row["snapshot_date"] = cc[0].isoformat()
            https_any = cc[1].lower().startswith("https://")
            hdr = cc[2]
    if https_any is None:
        return row                                           # no capture: all four unobserved
    row["web_no_https"] = int(not https_any)
    if https_any:
        valid = ct_valid_on(domain, end, hosts)
        row["web_cert_bad"] = None if valid is None else int(not valid)
        row["web_no_hsts"] = None if hdr is None else int("strict-transport-security" not in hdr)
    else:
        row["web_cert_bad"], row["web_no_hsts"] = 0, 1
    if hdr is not None:
        row["eol_software"] = eol_check([hdr.get("server", ""), hdr.get("x-powered-by", "")], end)
    return row


def canary():
    host, on = CANARY
    caps = wayback_captures(host, on - timedelta(days=60), on)
    caps = [c for c in caps if c["original"].startswith("https://")]
    hdr = wayback_headers(max(caps, key=lambda c: c["timestamp"])["timestamp"], caps[0]["original"]) if caps else None
    if not hdr or "strict-transport-security" not in hdr:
        sys.exit("Archive canary failed: archived original headers were not readable from the Wayback Machine. "
                 "Check network access to web.archive.org and rerun.")


def main(matched):
    canary()
    m = pd.read_csv(matched, dtype=str)
    pairs = m[["domain", "index_date"]].dropna().drop_duplicates()
    path = OUT / "history.csv"
    done = set()
    if path.exists():
        prev = pd.read_csv(path, dtype=str)
        done = set(zip(prev["domain"], prev["index_date"]))
    rows = []
    for i, (d, idx) in enumerate(pairs.itertuples(index=False)):
        if (d, idx) in done:
            continue
        rows.append(measure(d, idx))
        if len(rows) % 50 == 0:
            _flush(rows, path)
            rows = []
            print(f"history: {i + 1}/{len(pairs)}", file=sys.stderr)
    _flush(rows, path)


def _flush(rows, path):
    if not rows:
        return
    df = pd.DataFrame(rows)
    df.to_csv(path, mode="a", header=not path.exists(), index=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
