"""Domain registration date (covariate: domain age) from RDAP via rdap.org bootstrap.

Output  data/posture/rdap.csv  (domain, created; appended per domain, resumable)
Usage   python3 -m collect.rdap data/frames/sample.csv
"""
import sys
import pandas as pd

from common import DATA, Appender, RateLimiter, resumable_map, session

LIMIT = RateLimiter(5)


def created(domain):
    s = session()
    LIMIT.wait()
    try:
        r = s.get(f"https://rdap.org/domain/{domain}", timeout=30)
        for e in r.json().get("events", []):
            if e.get("eventAction") == "registration":
                return {"domain": domain, "created": e["eventDate"][:10]}
    except Exception:
        pass
    return {"domain": domain, "created": None}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    doms = list(pd.read_csv(sys.argv[1], dtype=str)["domain"].dropna().unique())
    resumable_map(created, doms, Appender(DATA / "posture" / "rdap.csv", ["domain", "created"], "domain"), lambda d: d, 8)
