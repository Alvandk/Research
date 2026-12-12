"""Download the public frame inputs into $WL_DATA/inputs.

  sam      SAM.gov Entity Management public monthly V2 extract (needs SAM_API_KEY; a public key allows
           about 10 requests a day, so at most a handful are spent here)
  nppes    NPPES full replacement monthly file (zip, read in place by collect.frames_health)
  cms      CMS Doctors and Clinicians national file and CMS Hospital General Information
  mirta    MIRTA DoD Sites - Boundary polygons (DISDI, ArcGIS feature service listed on data.gov) as GeoJSON

Usage  python3 -m ci.fetch_inputs sam|nppes|cms|mirta
"""
import datetime as dt
import json
import os
import re
import sys

from common import DATA, session

IN = DATA / "inputs"
IN.mkdir(parents=True, exist_ok=True)
SAM_API = "https://api.sam.gov/data-services/v1/extracts"
NPPES_PAGE = "https://download.cms.gov/nppes/NPI_Files.html"
CMS_META = "https://data.cms.gov/provider-data/api/1/metastore/schemas/dataset/items/{}"
MIRTA = "https://services7.arcgis.com/n1YM8pTrFmm7L4hs/ArcGIS/rest/services/mirta/FeatureServer/1/query"


def _stream(resp, path):
    tmp = path.with_suffix(path.suffix + ".part")
    with tmp.open("wb") as fh:
        for chunk in resp.iter_content(1 << 20):
            fh.write(chunk)
    tmp.rename(path)
    print(f"{path.name}: {path.stat().st_size / 1e6:.0f} MB", file=sys.stderr)


def _is_zip(path):
    with path.open("rb") as fh:
        return fh.read(2) == b"PK"


def sam():
    key = os.environ.get("SAM_API_KEY")
    if not key:
        sys.exit("SAM_API_KEY is not set")
    out = IN / "sam_public_monthly.zip"
    if out.exists() and _is_zip(out):
        return
    s = session()
    today = dt.date.today()
    first_sundays = []
    for back in range(3):
        y, m = (today.year, today.month - back) if today.month - back > 0 else (today.year - 1, today.month - back + 12)
        d = dt.date(y, m, 1)
        d += dt.timedelta(days=(6 - d.weekday()) % 7)
        if d <= today:
            first_sundays.append(d)
    tries = [{"fileType": "ENTITY", "sensitivity": "PUBLIC", "frequency": "MONTHLY", "charset": "UTF8"}]
    tries += [{"fileName": f"SAM_PUBLIC_MONTHLY_V2_{d:%Y%m%d}.ZIP"} for d in first_sundays]
    for params in tries:
        r = s.get(SAM_API, params={"api_key": key, **params}, stream=True, timeout=600, allow_redirects=True)
        ctype = r.headers.get("content-type", "")
        if r.status_code == 200 and ("zip" in ctype or "octet-stream" in ctype):
            _stream(r, out)
            if _is_zip(out):
                print(f"SAM extract via {params}", file=sys.stderr)
                return
            out.unlink()
        else:
            print(f"SAM {params}: HTTP {r.status_code} {ctype} {r.text[:300]!r}", file=sys.stderr)
    sys.exit("No SAM public monthly extract could be downloaded")


def nppes():
    s = session()
    html = s.get(NPPES_PAGE, timeout=60).text
    names = sorted(set(re.findall(r"NPPES_Data_Dissemination_[A-Za-z]+_\d{4}(?:_V2)?\.zip", html)))
    if not names:
        sys.exit("No NPPES monthly file link found")
    name = names[-1] if len(names) == 1 else max(names, key=lambda n: dt.datetime.strptime(" ".join(n.split("_")[3:5]).replace(".zip", ""), "%B %Y"))
    out = IN / "nppes.zip"
    if out.exists() and _is_zip(out):
        return
    _stream(s.get(f"https://download.cms.gov/nppes/{name}", stream=True, timeout=3600), out)
    (IN / "nppes_source.txt").write_text(name + "\n")


def cms():
    s = session()
    for ds, fname in (("mj5m-pzi6", "dac.csv"), ("xubh-q36u", "hospitals.csv")):
        out = IN / fname
        if out.exists():
            continue
        meta = s.get(CMS_META.format(ds), timeout=60).json()
        url = meta["distribution"][0]["downloadURL"]
        _stream(s.get(url, stream=True, timeout=3600), out)
        (IN / f"{fname}.source.txt").write_text(f"{url}\nmodified {meta.get('modified')}\n")


def mirta():
    out = IN / "mirta_boundaries.geojson"
    if out.exists():
        return
    s = session()
    feats, offset = [], 0
    while True:
        r = s.get(MIRTA, params={"where": "1=1", "outFields": "*", "outSR": 4326, "f": "geojson",
                                 "resultOffset": offset, "resultRecordCount": 200}, timeout=300)
        r.raise_for_status()
        got = r.json().get("features", [])
        feats += got
        if len(got) < 200:
            break
        offset += len(got)
    expected = s.get(MIRTA, params={"where": "1=1", "returnCountOnly": "true", "f": "json"}, timeout=60).json()["count"]
    if len(feats) != expected:
        sys.exit(f"MIRTA: got {len(feats)} of {expected} boundaries")
    out.write_text(json.dumps({"type": "FeatureCollection", "features": feats}))
    print(f"MIRTA boundaries: {len(feats)}", file=sys.stderr)


if __name__ == "__main__":
    {"sam": sam, "nppes": nppes, "cms": cms, "mirta": mirta}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
