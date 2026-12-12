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
    s = (name if isinstance(name, str) else "").lower().replace("&", " and ")
    s = re.sub(r"[^a-z0-9 ]+", " ", s)
    s = re.sub(_SUFFIXES, " ", s)
    return re.sub(r"\s+", " ", s).strip()


def norm_phone(p: str) -> str:
    d = re.sub(r"\D", "", p if isinstance(p, str) else "")
    return d[-10:] if len(d) >= 10 else ""


def registrable_domain(url_or_host: str) -> str:
    """eTLD+1 using the public suffix list via tldextract when available."""
    if not isinstance(url_or_host, str):
        return ""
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


class Appender:
    """Append rows to a CSV as each one finishes (thread-safe), so a long step resumes where it stopped.

    `done` holds the key values already on disk. A line cut off by an interrupted run is dropped on open.
    """

    def __init__(self, path, columns, key):
        import csv
        self.path, self.columns, self.key = Path(path), list(columns), key
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.done = set()
        if self.path.exists() and self.path.stat().st_size:
            raw = self.path.read_bytes()
            if not raw.endswith(b"\n"):
                self.path.write_bytes(raw[: raw.rfind(b"\n") + 1])
            with self.path.open(newline="") as fh:
                self.done = {r[key] for r in csv.DictReader(fh) if r.get(key)}
            self.fh = self.path.open("a", newline="")
        else:
            self.fh = self.path.open("w", newline="")
            csv.writer(self.fh).writerow(self.columns)
            self.fh.flush()
        self._csv = csv

    def write(self, rows):
        """Write one item's rows in a single flush (a dict or a list of dicts)."""
        import io
        rows = [rows] if isinstance(rows, dict) else rows
        buf = io.StringIO()
        w = self._csv.DictWriter(buf, self.columns, extrasaction="ignore")
        for r in rows:
            w.writerow({k: ("" if v is None else v) for k, v in r.items()})
        with self.lock:
            self.fh.write(buf.getvalue())
            self.fh.flush()
            for r in rows:
                self.done.add(str(r[self.key]))

    def close(self):
        self.fh.close()


def resumable_map(fn, items, appender, key_of, workers=8):
    """Run fn over the items not yet in appender.done; each result (dict or list of dicts) is appended as it finishes."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    todo = [it for it in items if str(key_of(it)) not in appender.done]
    print(f"{len(items) - len(todo)} done earlier, {len(todo)} to go", flush=True)
    with ThreadPoolExecutor(workers) as ex:
        futs = [ex.submit(fn, it) for it in todo]
        for i, f in enumerate(as_completed(futs), 1):
            appender.write(f.result())
            if i % 1000 == 0:
                print(f"{i}/{len(todo)}", flush=True)
    appender.close()
