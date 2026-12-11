"""Assemble the T0 analysis dataset: one row per sampled organization with the 12 indicators and PWI.

Inputs   data/frames/sample.csv, data/frames/domains.csv, data/posture/dns.csv, data/posture/exposure.csv,
         data/posture/rdap.csv (domain, created)
Output   data/analysis/t0.csv

Usage    python3 -m analysis.build_dataset
"""
import sys

import numpy as np
import pandas as pd

from common import CFG, DATA

A = DATA / "analysis"
A.mkdir(parents=True, exist_ok=True)
IND = ["spf_missing", "spf_permissive", "dmarc_missing", "dmarc_none",
       "web_no_https", "web_cert_bad", "eol_software", "web_no_hsts",
       "rdp_exposed", "smb_telnet_db_exposed", "vpn_kev", "kev_exposed"]
EMAIL, WEB, EXPO = IND[:4], IND[4:8], IND[8:]
HIST = IND[4:8]                      # web subscore: the indicators archives can reconstruct


def pwi(df, cols, min_obs):
    obs = df[cols].notna().sum(axis=1)
    val = df[cols].sum(axis=1, min_count=1) / obs
    return val.where(obs >= min_obs)


def build(sample=None, out=None):
    s = pd.read_csv(sample or DATA / "frames" / "sample.csv", dtype=str)
    d = pd.read_csv(DATA / "frames" / "domains.csv", dtype=str)
    web = [c for c in d.columns if c.startswith("web_")]
    s = s.drop(columns=[c for c in ["domain", "method", "confidence"] + web if c in s.columns]).merge(
        d[["frame_id", "domain", "method", "confidence"] + web], on="frame_id", how="left")
    dns_ = pd.read_csv(DATA / "posture" / "dns.csv", dtype=str)
    ex = pd.read_csv(DATA / "posture" / "exposure.csv", dtype=str)
    df = s.merge(dns_, on="domain", how="left").merge(ex, on="domain", how="left")
    rd = DATA / "posture" / "rdap.csv"
    if rd.exists():
        r = pd.read_csv(rd, dtype=str)
        df = df.merge(r, on="domain", how="left")
        df["domain_age_years"] = (pd.Timestamp.now("UTC").tz_localize(None) - pd.to_datetime(df["created"], errors="coerce", utc=True).dt.tz_localize(None)).dt.days / 365.25
    for c in IND + ["no_attributable_ip", "dkim_found", "vpn_exposed"]:
        if c in df:
            df[c] = pd.to_numeric(df[c], errors="coerce")
    # Exposure indicators are 0 (not missing) when no IP is attributable; the flag drives a robustness check
    na_ip = df["no_attributable_ip"] == 1
    for c in EXPO:
        df.loc[na_ip & df[c].isna(), c] = 0
    df["pwi"] = pwi(df, IND, CFG["posture"]["min_indicators_pwi"])
    df["sub_email"] = df[EMAIL].mean(axis=1)
    df["sub_web"] = df[WEB].mean(axis=1)
    df["sub_expo"] = df[EXPO].mean(axis=1)
    df["hosting_type"] = df["hosting_type"].fillna("unknown") if "hosting_type" in df else "unknown"
    df["log_domain_age"] = np.log1p(pd.to_numeric(df.get("domain_age_years"), errors="coerce"))
    df["log_dod"] = np.log1p(pd.to_numeric(df.get("dod_obligations"), errors="coerce").clip(lower=0))
    df["miles_to_base"] = pd.to_numeric(df.get("miles_to_base"), errors="coerce")
    df.to_csv(out or A / "t0.csv", index=False)
    print(df.groupby("stratum")["pwi"].describe().round(3).to_string(), file=sys.stderr)
    return df


if __name__ == "__main__":
    build()
