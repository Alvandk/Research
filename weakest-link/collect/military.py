"""Military-serving flag: distance from each practice to the nearest DoD installation boundary.

Inputs
  * data/frames/health_frame.csv
  * MIRTA DoD Sites - Boundaries (GeoJSON), from DoD DISDI or the HIFLD Open mirror
  * Optional: data/tricare/tdp_sample.csv  (manual sample from the United Concordia TDP directory;
    columns name, city, state). The directory is not scraped unless its terms of use allow it.

Addresses are geocoded with the U.S. Census Bureau batch geocoder (public, no key).

Output  data/frames/health_military.csv  (npi/nname/state + lat, lon, miles_to_base, tdp_network)

Usage   python3 -m collect.military MIRTA_BOUNDARIES.geojson
"""
import csv
import io
import json
import sys

import pandas as pd
from pyproj import Transformer
from shapely.geometry import Point, shape
from shapely.ops import transform
from shapely.strtree import STRtree

from common import DATA, norm_name, session

FR = DATA / "frames"
GEOCODER = "https://geocoding.geo.census.gov/geocoder/locations/addressbatch"
M_PER_MILE = 1609.344
to_albers = Transformer.from_crs("EPSG:4326", "EPSG:5070", always_xy=True).transform  # CONUS equal-area, metres


def geocode(df):
    """Census batch geocoder, 9,000 addresses per batch; each batch is saved so a rerun resumes."""
    s = session()
    cache = FR / "geocode_batches"
    cache.mkdir(exist_ok=True)
    out = []
    for start in range(0, len(df), 9000):
        part = df.iloc[start:start + 9000]
        done = cache / f"{start:07d}_{len(df)}.csv"
        if done.exists():
            out += [tuple(r) for r in pd.read_csv(done).itertuples(index=False)]
            continue
        got = []
        buf = io.StringIO()
        w = csv.writer(buf)
        for i, r in part.iterrows():
            w.writerow([i, r["addr"], r["city"], r["state"], r["zip"]])
        resp = s.post(GEOCODER, files={"addressFile": ("a.csv", buf.getvalue())},
                      data={"benchmark": "Public_AR_Current"}, timeout=900)
        resp.raise_for_status()
        for row in csv.reader(io.StringIO(resp.text)):
            if len(row) >= 6 and row[2] == "Match":
                lon, lat = map(float, row[5].split(","))
                got.append((int(row[0]), lat, lon))
        pd.DataFrame(got, columns=["idx", "lat", "lon"]).to_csv(done, index=False)
        out += got
        print(f"geocoded {start + len(part)}/{len(df)}", file=sys.stderr)
    g = pd.DataFrame(out, columns=["idx", "lat", "lon"]).set_index("idx")
    return df.join(g)


def distances(df, geojson_path):
    gj = json.loads(open(geojson_path).read())
    polys = [transform(to_albers, shape(f["geometry"])) for f in gj["features"] if f.get("geometry")]
    tree = STRtree(polys)
    miles = []
    for lat, lon in zip(df["lat"], df["lon"]):
        if pd.isna(lat):
            miles.append(float("nan"))
            continue
        p = Point(to_albers(lon, lat))
        nearest = polys[tree.nearest(p)]
        miles.append(nearest.distance(p) / M_PER_MILE)
    df["miles_to_base"] = miles
    return df


def main(geojson_path):
    f = pd.read_csv(FR / "health_frame.csv", dtype=str)
    f = f[f["stratum"].isin(["small_dental", "small_medical"])].reset_index(drop=True)
    f = distances(geocode(f), geojson_path)
    tdp = DATA / "tricare" / "tdp_sample.csv"
    if tdp.exists():
        t = pd.read_csv(tdp, dtype=str)
        keys = set(zip(t["name"].map(norm_name), t["state"].str.upper()))
        f["tdp_network"] = [(n, s) in keys for n, s in zip(f["nname"], f["state"])]
    f.to_csv(FR / "health_military.csv", index=False)
    print(f["miles_to_base"].describe().to_string(), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
