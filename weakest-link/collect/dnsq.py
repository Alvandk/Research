"""DNS lookups through a declared resolver, with a canary check.

A filtering or broken resolver returns empty answers, which would be scored as missing SPF/DMARC.
Every run therefore starts with canary queries for records known to exist and stops if any fails.

Backends (config posture.dns_backend):
  udp  dnspython against posture.resolvers (default: public recursive resolvers)
  doh  DNS-over-HTTPS JSON API (posture.doh_url), for networks that block outbound port 53
"""
import sys

import dns.resolver

from common import CFG, RateLimiter, session

P = CFG["posture"]
LIMIT = RateLimiter(P["dns_qps"])
BACKEND = P.get("dns_backend", "udp")
CANARIES = [("google.com", "MX"), ("_dmarc.google.com", "TXT"), ("gmail.com", "TXT"), ("cisa.gov", "A")]
TYPES = {"A": 1, "MX": 15, "TXT": 16}

_res = dns.resolver.Resolver(configure=False)
_res.nameservers = P.get("resolvers", ["1.1.1.1", "8.8.8.8"])
_res.timeout, _res.lifetime = 4, 8
_sess = None


def _doh(name, rtype):
    global _sess
    _sess = _sess or session()
    r = _sess.get(P.get("doh_url", "https://dns.google/resolve"), params={"name": name, "type": rtype}, timeout=15)
    j = r.json()
    if j.get("Status") == 3:          # NXDOMAIN
        return []
    if j.get("Status") != 0:
        return None
    out = []
    for a in j.get("Answer", []):
        if a.get("type") != TYPES[rtype]:
            continue
        d = a["data"]
        out.append(d if rtype != "TXT" else (d if d.startswith('"') else f'"{d}"'))
    return out


def q(name, rtype):
    """List of answer strings; [] if the name or type has no records; None if the lookup failed."""
    LIMIT.wait()
    if BACKEND == "doh":
        try:
            return _doh(name, rtype)
        except Exception:
            return None
    try:
        return [r.to_text() for r in _res.resolve(name, rtype)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except Exception:
        return None


def canary():
    bad = [(n, t) for n, t in CANARIES if not q(n, t)]
    if bad:
        sys.exit(f"DNS canary failed for {bad} via backend '{BACKEND}'. The resolver is filtering or unreachable; "
                 "set posture.dns_backend / posture.resolvers in config/study.yaml and rerun.")
