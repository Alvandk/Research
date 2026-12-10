# Who Hosts the Agents? Collection and Analysis Package

Public databases only. No scanning and no contact with any host.

## Files

- `discover.py`: finds unreported attack hosts (Shodan, Censys, crt.sh, ThreatFox) and merges them into the seed list
- `collect.py`: weekly tracking (Shodan InternetDB for exposure, RIPEstat for network and location)
- `prepare_reference.py`: baseline (routed IPv4 space per ASN) and automatic owners from two CAIDA files
- `build_owners.py`: applies hand-coded ownership (`owner_overrides.csv`) and writes `owners.csv` and `owners_registered.csv`
- `analysis.py`: tables, hypothesis tests and figures for Section 5
- `test/`: synthetic data used only to check that the code runs. Not research data.

## Sources and cost

| Source | Used for | Key | Cost |
| --- | --- | --- | --- |
| FBI, Talos | Reported seed IPs | none | $0 |
| Shodan InternetDB | Weekly exposure | none | $0 |
| RIPEstat | ASN, prefix, location, baseline | none | $0 |
| CAIDA, PeeringDB | Ownership | none | $0 |
| crt.sh | Sibling domains from certificate logs | none | $0 |
| ThreatFox | Community-reported IPs | `THREATFOX_AUTH_KEY` (free account) | $0 |
| Shodan search | Fingerprinting and discovery | `SHODAN_API_KEY` | $49 one-time Membership; try the free academic upgrade with your AMU email first |
| Censys | Discovery (second engine) | `CENSYS_API_TOKEN`, optional `CENSYS_ORG_ID` | Free tier (100 credits/month) or research access |

Set keys as environment variables. Never put them in files you share.

## Step 1: build `seeds.csv`

Columns: `ip, source, reported_date`

- FBI FLASH-20261113-001 and PSA I-120526-PSA indicator IPs (`source` = FBI)
- Cisco Talos IOC files (`source` = Talos)

Keep one row per IP with the earliest report date. Start from `artex_ip_indicators_commercial_use.csv` in the earlier ARTEX package (2,672 IPs, already license-cleared). Optional: put domains named in the reports in `disc/domains.txt`, one per line.

## Step 2: discover (once at the start, then monthly)

```
python3 discover.py fingerprint seeds.csv disc/
```
Looks up 300 seed IPs in Shodan and lists the features they share. Writes `disc/fingerprints.csv` and a draft `disc/queries.txt`.

**Review `queries.txt` by hand.** Delete generic features (default nginx or Apache pages, common CDN certificates, titles like "Login"). Keep only features that point to the attack framework. Rewrite Censys lines in CenQL and test them on the free tier first.

```
python3 discover.py search    seeds.csv disc/ --max-pages 5
python3 discover.py crtsh     seeds.csv disc/
python3 discover.py threatfox seeds.csv disc/ --tags ARTEX
python3 discover.py merge     seeds.csv disc/
```

`merge` scores every candidate and writes `disc/seeds_merged.csv`. A discovered host is kept only if its score is 2 or more:
- +1 for each distinct seed fingerprint it matches (HTML hash, favicon, JARM, certificate, title)
- +1 if two or more independent methods found it

Kept hosts get `source` = `disc-shodan`, `disc-censys`, `disc-crtsh` or a combination. ThreatFox IPs are reported IOCs and get `source` = `ThreatFox`. Check `disc/candidates_scored.csv` and hand-verify a random 50 confirmed hosts; record the false-positive rate.

## Step 3: run weekly for 13 weeks (same weekday each time)

```
python3 collect.py disc/seeds_merged.csv data/ --workers 8 --sleep 0.1
```

Appends a week to `data/hosts.csv` and updates `data/asn_seen.csv` and `data/baseline.csv`. About 15 minutes for 3,200 IPs with 8 workers. Lookups that fail are written with `exposed` blank, not counted as taken down. After a monthly discovery run, keep using the newest `seeds_merged.csv`; new hosts start tracking from the week they were found.

After the first run, count distinct `deployment_key` values. The target is 1,000 to 1,500 deployments; the minimum is 700.

Before the first run, check `AI_GATEWAY_PORTS` in `collect.py` against the published gateway indicators.

## Step 4: ownership and baseline (once, then for new ASNs)

Download two CAIDA files (free): the latest `routeviews-rv2-*.pfx2as.gz` and `*.as-org2info.txt.gz`.

```
python3 prepare_reference.py routeviews-rv2-YYYYMMDD-1200.pfx2as.gz YYYYMMDD.as-org2info.txt.gz ref/
python3 build_owners.py ref/owners_auto.csv owner_overrides.csv ref/
```

`owner_overrides.csv` holds the hand-coded networks with an evidence level and the evidence:
- A: parent documented in filings or company records
- B: registered in an allied country but operated from elsewhere (registry addresses, address-space holder, host location); coded to the operating jurisdiction
- C: registration country only

Code every ASN that carries at least 1% of hosts. Have a second person code a sample of 30 independently and record agreement.

## Step 5: analyze after week 13

```
python3 analysis.py data/hosts.csv ref/owners.csv ref/baseline.csv out/
python3 analysis.py data/hosts.csv ref/owners.csv ref/baseline.csv out_reported/   --origin reported
python3 analysis.py data/hosts.csv ref/owners.csv ref/baseline.csv out_discovered/ --origin discovered
python3 analysis.py data/hosts.csv ref/owners.csv ref/baseline.csv out_fbi/        --framework FBI
python3 analysis.py data/hosts.csv ref/owners_registered.csv ref/baseline.csv out_registered/
```

## Outputs (aggregates only; no IP addresses are written)

| File | Paper section |
| --- | --- |
| table1_*_by_parent_class.csv | 5.1, RQ1 |
| table2_top10_providers.csv | 5.1, H1 |
| table3_allied_territory_by_parent.csv | 5.2, RQ2 |
| h2_overrepresentation.csv, figure1_overrepresentation.png | 5.3, H2 |
| h3_exposure_medians.csv, figure2_exposure_survival.png | 5.4, RQ3/H3 |
| table4_ai_gateway_colocation.csv | 5.5, RQ4 |
| table5_reported_vs_discovered.csv | 5.6, selection-bias check |
| summary.txt | concentration, test statistics, unresolved ownership share, origin comparison |

## Rules

- Database lookups and DNS resolution only. Do not scan, connect to, log in to or interact with any host.
- Non-commercial CMurk research. Do not use this data for intSignal work.
- Follow each source's terms. Credit Shodan, Censys, crt.sh and abuse.ch in the paper.
- Keep raw files and keys in CMurk storage. Publish aggregates by provider and jurisdiction only.
