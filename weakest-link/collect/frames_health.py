"""Build the dental, medical and large-healthcare frames.

Inputs (all public downloads)
  * NPPES full replacement monthly file: the zip itself or the npidata_pfile_*.csv inside it
    https://download.cms.gov/nppes/NPI_Files.html
  * CMS Doctors and Clinicians national downloadable file (DAC_NationalDownloadableFile.csv)
    https://data.cms.gov/provider-data/dataset/mj5m-pzi6
  * CMS Hospital General Information (dataset xubh-q36u)
  * Optional: state license-board exports in data/boards/<STATE>_<dental|medical>.csv with at least
    columns name, city, status. Used only to confirm active licensure (board_confirmed flag).

Output  data/frames/health_frame.csv

Usage   python3 -m collect.frames_health NPPES_CSV DAC_CSV HOSPITAL_CSV
"""
import sys
from pathlib import Path

import pandas as pd

from common import CFG, DATA, norm_name, norm_phone

OUT = DATA / "frames"
OUT.mkdir(parents=True, exist_ok=True)
T = CFG["taxonomy"]
S = CFG["size_rules"]

NP = {"npi": "NPI", "etype": "Entity Type Code",
      "name": "Provider Organization Name (Legal Business Name)",
      "addr": "Provider First Line Business Practice Location Address",
      "city": "Provider Business Practice Location Address City Name",
      "state": "Provider Business Practice Location Address State Name",
      "zip": "Provider Business Practice Location Address Postal Code",
      "phone": "Provider Business Practice Location Address Telephone Number",
      "deact": "NPI Deactivation Date"}
TAX = [f"Healthcare Provider Taxonomy Code_{i}" for i in range(1, 16)]
PRIM = [f"Healthcare Provider Primary Taxonomy Switch_{i}" for i in range(1, 16)]


def _primary_taxonomy(df):
    out = pd.Series("", index=df.index)
    for t, p in zip(TAX, PRIM):
        hit = (df[p] == "Y") & (out == "")
        out[hit] = df.loc[hit, t]
    empty = out == ""
    out[empty] = df.loc[empty, TAX[0]].fillna("")
    return out


def _open_nppes(path):
    if str(path).lower().endswith(".zip"):
        import re
        import zipfile
        z = zipfile.ZipFile(path)
        name = next(n for n in z.namelist() if re.search(r"npidata_pfile_[\d-]+\.csv$", n))
        return z.open(name)
    return open(path, "rb")


def load_nppes(path):
    cols = list(NP.values()) + TAX + PRIM
    parts = []
    for chunk in pd.read_csv(_open_nppes(path), usecols=cols, dtype=str, chunksize=500_000):
        chunk = chunk[(chunk[NP["etype"]] == "2") & chunk[NP["deact"]].isna()]
        chunk["taxonomy"] = _primary_taxonomy(chunk)
        keep = chunk["taxonomy"].str.startswith((T["dental_prefix"], *T["group_prefixes"], *T["physician_prefixes"]))
        parts.append(chunk[keep])
    df = pd.concat(parts).rename(columns={v: k for k, v in NP.items()})
    df["zip"] = df["zip"].str[:5]
    df["phone10"] = df["phone"].map(norm_phone)
    df["nname"] = df["name"].map(norm_name)
    df["kind"] = df["taxonomy"].str.startswith(T["dental_prefix"]).map({True: "dental", False: "medical"})
    # Locations per organization name within a state (multi-site practices are not "small")
    df["addr_key"] = df["addr"].str.upper().str.replace(r"\W", "", regex=True) + df["zip"]
    df["n_locations"] = df.groupby(["nname", "state"])["addr_key"].transform("nunique")
    return df[["npi", "name", "nname", "addr", "city", "state", "zip", "phone10", "taxonomy", "kind", "n_locations"]]


def load_dac(path):
    dac = pd.read_csv(path, dtype=str, usecols=["Facility Name", "org_pac_id", "num_org_mem", "State", "Telephone Number"])
    dac = dac.dropna(subset=["org_pac_id"]).drop_duplicates("org_pac_id")
    dac["nname"] = dac["Facility Name"].map(norm_name)
    dac["num_org_mem"] = pd.to_numeric(dac["num_org_mem"], errors="coerce")
    dac["phone10"] = dac["Telephone Number"].map(norm_phone)
    return dac.rename(columns={"State": "state"})


def load_boards():
    rows = []
    for f in sorted((DATA / "boards").glob("*_*.csv")):
        state, kind = f.stem.split("_", 1)
        b = pd.read_csv(f, dtype=str)
        b = b[b.get("status", "active").astype(str).str.lower().str.contains("activ")]
        rows.append(pd.DataFrame({"nname": b["name"].map(norm_name), "state": state.upper(), "kind": kind}))
    return pd.concat(rows).drop_duplicates() if rows else pd.DataFrame(columns=["nname", "state", "kind"])


def build(nppes, dac_path, hosp_path):
    df = load_nppes(nppes)
    dac = load_dac(dac_path)
    # Group size: match on name + state, else on phone + state
    size = dac.groupby(["nname", "state"])["num_org_mem"].max().rename("clinicians")
    df = df.join(size, on=["nname", "state"])
    by_phone = dac[dac["phone10"] != ""].groupby(["phone10", "state"])["num_org_mem"].max().rename("clin_p")
    df = df.join(by_phone, on=["phone10", "state"])
    df["clinicians"] = df["clinicians"].fillna(df.pop("clin_p"))

    dental = df[(df["kind"] == "dental") & (df["n_locations"] == 1)].copy()
    dental["stratum"] = "small_dental"
    med = df[df["kind"] == "medical"].copy()
    med["stratum"] = None
    med.loc[(med["clinicians"] <= S["small_medical_max_clinicians"]) & (med["n_locations"] == 1), "stratum"] = "small_medical"
    med.loc[med["clinicians"] >= S["large_healthcare_min_clinicians"], "stratum"] = "large_healthcare"
    med = med[med["stratum"].notna()]

    hosp = pd.read_csv(hosp_path, dtype=str)
    hosp = pd.DataFrame({"npi": "", "name": hosp["Facility Name"], "nname": hosp["Facility Name"].map(norm_name),
                         "addr": hosp["Address"], "city": hosp["City/Town"], "state": hosp["State"],
                         "zip": hosp["ZIP Code"].str[:5], "phone10": hosp["Telephone Number"].map(norm_phone),
                         "taxonomy": "hospital", "kind": "medical", "n_locations": 1, "clinicians": None,
                         "stratum": "large_healthcare"})
    frame = pd.concat([dental, med, hosp], ignore_index=True)
    frame = frame.drop_duplicates(["nname", "state", "stratum"])

    boards = load_boards()
    if len(boards):
        key = boards.assign(board_confirmed=True).set_index(["nname", "state", "kind"])["board_confirmed"]
        frame = frame.join(key, on=["nname", "state", "kind"])
        frame["board_confirmed"] = frame["board_confirmed"].fillna(False)
    frame.to_csv(OUT / "health_frame.csv", index=False)
    print(frame["stratum"].value_counts().to_string(), file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    build(*[Path(p) for p in sys.argv[1:]])
