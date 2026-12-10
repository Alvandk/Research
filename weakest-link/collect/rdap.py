"""Domain registration date (covariate: domain age) from RDAP via rdap.org bootstrap.

Output  data/posture/rdap.csv  (domain, created)
Usage   python3 -m collect.rdap data/frames/sample.csv
"""
import sys
from concurrent.futures import ThreadPoolExecutor

import pandas as pd

from common import DATA, RateLimiter, session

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
    doms = pd.read_csv(sys.argv[1], dtype=str)["domain"].dropna().unique()
    with ThreadPoolExecutor(8) as ex:
        pd.DataFrame(list(ex.map(created, doms))).to_csv(DATA / "posture" / "rdap.csv", index=False)
