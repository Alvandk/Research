"""End-of-life check for web server and framework versions disclosed in HTTP headers.

Server / X-Powered-By values such as "Apache/2.2.15", "nginx/1.14.0", "Microsoft-IIS/8.5" or "PHP/7.4.33"
are compared with end-of-life dates from endoflife.date as of a given date (the snapshot or index date).
IIS follows its Windows Server release.
"""
import json
import re
from datetime import date
from functools import lru_cache

from common import DATA, session

PRODUCTS = {"apache": "apache-http-server", "nginx": "nginx", "php": "php"}
# IIS version -> end of extended support of the Windows Server release that ships it
IIS_EOL = {"6.0": "2015-07-14", "7.0": "2020-01-14", "7.5": "2020-01-14", "8.0": "2023-10-10", "8.5": "2023-10-10"}
PAT = re.compile(r"(apache|nginx|php|microsoft-iis)/(\d+)\.(\d+)", re.I)
CACHE = DATA / "posture" / "eol_cache.json"


@lru_cache(maxsize=None)
def cycles(product):
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    cache = json.loads(CACHE.read_text()) if CACHE.exists() else {}
    if product not in cache:
        cache[product] = session().get(f"https://endoflife.date/api/{product}.json", timeout=30).json()
        CACHE.write_text(json.dumps(cache))
    return {str(c["cycle"]): c.get("eol") for c in cache[product]}


def _is_eol(eol, on):
    if eol is True:
        return True
    if not eol:
        return False
    return date.fromisoformat(str(eol)) <= on


def check(header_values, on):
    """1 if any disclosed product version was past end of life on `on`; 0 if versions were disclosed and none was;
    None if no version is disclosed (indicator unobserved from headers)."""
    seen = False
    for v in header_values:
        for name, major, minor in PAT.findall(v or ""):
            name = name.lower()
            seen = True
            if name == "microsoft-iis":
                eol = IIS_EOL.get(f"{major}.{minor}")
                if eol and date.fromisoformat(eol) <= on:
                    return 1
                continue
            cyc = cycles(PRODUCTS[name])
            key = f"{major}.{minor}" if f"{major}.{minor}" in cyc else major
            if key in cyc:
                if _is_eol(cyc[key], on):
                    return 1
            else:
                # a version older than every cycle endoflife.date still lists is past end of life
                listed = [tuple(int(x) for x in k.split("."))[:2] for k in cyc if re.fullmatch(r"\d+(\.\d+)?", k)]
                listed = [t if len(t) == 2 else (t[0], 0) for t in listed]
                if listed and (int(major), int(minor)) < min(listed):
                    return 1
    return 0 if seen else None
