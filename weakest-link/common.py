"""Shared helpers: configuration, HTTP session, rate limiting, pseudonymization, name normalization."""
import hashlib
import hmac
import os
import re
import threading
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
CFG = yaml.safe_load((ROOT / "config" / "study.yaml").read_text())
DATA = Path(os.environ.get("WL_DATA", ROOT / "data"))   # raw data: never committed
DATA.mkdir(parents=True, exist_ok=True)


def session():
    import requests
    s = requests.Session()
    s.headers["User-Agent"] = CFG["study"]["user_agent"]
    ca = Path.home() / ".ccr" / "ca-bundle.crt"
    if ca.exists():
        s.verify = str(ca)
    return s


class RateLimiter:
    """Global token bucket shared across threads."""

    def __init__(self, per_second):
        self.interval = 1.0 / per_second
        self.lock = threading.Lock()
        self.next = time.monotonic()

    def wait(self):
        with self.lock:
            now = time.monotonic()
            if now < self.next:
                time.sleep(self.next - now)
            self.next = max(now, self.next) + self.interval


def pseudonym(value: str) -> str:
    """Keyed hash used in place of organization names and domains in any shared file."""
    key = os.environ.get("WL_PSEUDO_KEY")
    if not key:
        raise SystemExit("Set WL_PSEUDO_KEY (a long random secret kept outside the repo).")
    return hmac.new(key.encode(), value.strip().lower().encode(), hashlib.sha256).hexdigest()[:16]


_SUFFIXES = r"\b(inc|incorporated|llc|l\.l\.c|ltd|limited|corp|corporation|co|company|pc|p\.c|pllc|pa|p\.a|lp|llp|dds|dmd|md|do|pllc|group|the)\b"


def norm_name(name: str) -> str:
    s = (name or "").lower().replace("&", " and ")
    s = re.sub(r"[^a-z0-9 ]+", " ", s)
    s = re.sub(_SUFFIXES, " ", s)
    return re.sub(r"\s+", " ", s).strip()


def norm_phone(p: str) -> str:
    d = re.sub(r"\D", "", p or "")
    return d[-10:] if len(d) >= 10 else ""


def registrable_domain(url_or_host: str) -> str:
    """eTLD+1 using the public suffix list via tldextract when available."""
    host = re.sub(r"^[a-z]+://", "", (url_or_host or "").strip().lower()).split("/")[0].split(":")[0]
    host = host.removeprefix("www.")
    if not host or "." not in host:
        return ""
    try:
        import tldextract
        ext = tldextract.extract(host)
        return f"{ext.domain}.{ext.suffix}" if ext.suffix else ""
    except ImportError:
        parts = host.split(".")
        return ".".join(parts[-2:])
