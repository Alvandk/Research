# Who Hosts the Agents? Replication code

Code and aggregate data for: Kiumarsi, A. (2026). "Who Hosts the Agents? Measuring the Ownership of AI Attack Infrastructure and What It Means for Allied Cyber Policy." CMurk.

The study traces published AI attack infrastructure (ARTEX) to the ultimate owner of each hosting network and compares ownership across jurisdictions. It uses public databases only: no scanning and no contact with any host.

## Contents

| File | Purpose |
|---|---|
| `collect.py` | Checks each seed IP in Shodan InternetDB (exposure) and RIPEstat (network, location) |
| `prepare_reference.py` | Builds the address-space baseline and automatic ownership from CAIDA files |
| `build_owners.py` | Applies hand-coded ownership from `owner_overrides.csv` |
| `owner_overrides.csv` | Hand-coded parents with evidence level (A, B, C) and sources |
| `analysis.py` | Tables, hypothesis tests and figures |
| `compare_groups.py` | Comparison with C2 servers, blocklisted and compromised hosts; hosting-only baseline |
| `sensitivity_by_source.py` | Parent-jurisdiction mix by reporting source and leave-one-source-out |
| `discover.py` | Optional discovery of unreported hosts (Shodan, Censys, crt.sh, ThreatFox); not used in the published snapshot |
| `aggregates/` | Published result tables (no IP addresses) |
| `test/` | Synthetic data for checking that the code runs |

## Data sources

FBI FLASH-20261113-001 and PSA I-120526-PSA; Cisco Talos IOCs (CC0); ReversingLabs and SOCRadar published indicators; Shodan InternetDB; RIPEstat; CAIDA AS Organizations and RouteViews Prefix-to-AS; PeeringDB; C2IntelFeeds; abuse.ch SSLBL; IPsum; Emerging Threats compromised IPs. Follow each source's terms of use.

Host-level data (IP addresses) are not published. Researchers can request them under a data-use agreement: alvand@cmurk.org.

## Reproduce

```
pip install pandas numpy scipy matplotlib
python3 collect.py seeds.csv data/ --workers 8 --sleep 0.1
python3 prepare_reference.py routeviews-rv2-YYYYMMDD-1200.pfx2as.gz YYYYMMDD.as-org2info.txt.gz ref/
python3 build_owners.py ref/owners_auto.csv owner_overrides.csv ref/
python3 analysis.py data/hosts.csv ref/owners_registered.csv ref/baseline.csv out/
python3 compare_groups.py data/hosts.csv routeviews-rv2-YYYYMMDD-1200.pfx2as.gz ref/owners_registered.csv ref/baseline.csv pdb_net.json comp/ out/
python3 sensitivity_by_source.py data/hosts.csv ref/owners_registered.csv 2026-12-09
```

`seeds.csv` has columns `ip, source, reported_date`. The main specification uses registration-country coding (`owners_registered.csv`); `owners.csv` gives the operation-based upper bound.

## Changes

- v1.1.0: C2 comparison group expanded to 778 servers (C2IntelFeeds 30- and 90-day lists plus SSLBL); seed-source sensitivity analysis added.
- v1.0.0: initial release.

## License

MIT. If you use this code, please cite the article (see `CITATION.cff`).
