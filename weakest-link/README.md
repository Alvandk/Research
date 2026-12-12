# The Weakest Link: replication code

Code and aggregate data for: Kiumarsi, A. (2027). "The Weakest Link: External Security Posture of Small Defense Contractors and Dental/Medical Practices as a National-Security Supply-Chain Risk." CMurk.

The study measures the external security posture of small defense contractors and small dental and medical practices against large organizations, tests whether posture predicts hacking breaches, and tests whether practices near military installations are any better protected. It uses public data and passive observation only. The plan was pre-registered on OSF before any posture data were collected (`prereg/`).

## Rules this code enforces

- **Passive only.** Public DNS queries, robots.txt and one homepage request per candidate domain. Exposure data come from Shodan InternetDB (free, non-commercial) and Certificate Transparency; historical web posture from the Wayback Machine, Common Crawl and CT logs. No port scans, vulnerability checks, path enumeration or logins.
- **No organization is named.** Published outputs are aggregates with every cell at n >= 10 (`outputs/aggregates/`). Raw data live outside the repo (`WL_DATA`) and are never committed.
- **Firewall.** Data are collected under CMurk for non-commercial research. No study data, organization list or finding is shared with intSignal or used commercially.
- **Registered analysis.** `analysis/confirmatory.py` implements the registered tests only; everything else is in `analysis/secondary.py` and is labeled robustness or exploratory.

## Contents

| Path | Purpose |
|---|---|
| `config/study.yaml` | Registered parameters: seed, strata targets, thresholds, indicator rules |
| `collect/frames_defense.py` | DoD awardees and subawardees (USASpending) joined to the SAM.gov public extract |
| `collect/frames_health.py` | Dental, medical and large-healthcare frames from NPPES, CMS Doctors and Clinicians, CMS hospitals |
| `collect/military.py` | Census geocoding and distance to DoD installation boundaries (MIRTA) |
| `collect/sample.py` | Stratified random draw and post-confirmation finalization |
| `collect/domains.py` | Domain discovery and confirmation; web indicators 5, 6, 8 from the same request |
| `collect/dnsq.py`, `posture_dns.py` | SPF, DMARC, DKIM, MX through a declared resolver with a canary check |
| `collect/exposure.py` | CT subdomains, Shodan InternetDB host data, KEV matching, IP attribution, indicators 7, 9-12 |
| `collect/eol.py` | End-of-life check of disclosed server/framework versions (endoflife.date) |
| `collect/web_history.py` | Historical web posture at each index date (Wayback, Common Crawl, CT) for the case-control analysis |
| `collect/rdap.py` | Domain age |
| `collect/breaches.py` | HHS OCR breach portal export; California AG list and notice text |
| `link/link_breaches.py` | Blinded candidate linkage and review rules |
| `link/code_notices.py` | Data-type coding of breach notices; Cohen's kappa |
| `analysis/` | Dataset build, matching, confirmatory tests, robustness, exploratory, LaTeX/CSV reporting |
| `figures/make_figures.py` | Manuscript figures |
| `manuscript/` | Elsevier `elsarticle` source; numbers are filled from `manuscript/generated/` |
| `submission/` | Cover letter, highlights, built manuscript |
| `ci/fetch_inputs.py` | Downloads the frame inputs (SAM.gov extract, NPPES, CMS files, MIRTA boundaries) |
| `ci/drive.py` | Unattended runner: carries out the pipeline steps in order within a time budget; long steps resume |
| `DEVIATIONS.md` | Every change made after registration |
| `tests/make_synthetic.py` | Random synthetic fixture to check the analysis code runs (never used in the paper) |

## Reproduce

```
pip install -r requirements.txt
export WL_DATA=/secure/path/wl_data WL_PSEUDO_KEY=<long random secret>
./run.sh test                                   # synthetic end-to-end check
./run.sh frames SAM_PUBLIC_MONTHLY_V2_YYYYMMDD.ZIP npidata_pfile.csv DAC_NationalDownloadableFile.csv Hospital_General_Information.csv mirta_boundaries.geojson
./run.sh window                                 # 14-day collection window -> T0
./run.sh breaches
./run.sh link                                   # then review data/link/review_sheet.csv (two reviewers)
./run.sh cases YYYY-MM-DD                       # freeze date
./run.sh analyze
./run.sh paper
./run.sh prospective T0_DATE                    # 12 months after T0
```

Unattended alternative to the `frames`, `window` and `breaches` stages: `python -m ci.drive --minutes 320`, repeated until it reports the collection complete (`SAM_API_KEY` set for the SAM.gov download). The inputs are fetched by `ci/fetch_inputs.py`.

If outbound port 53 is blocked, set `posture.dns_backend: doh` in `config/study.yaml`. The DNS step stops if canary records do not resolve, and the history step stops if archived headers are not readable.

## License

MIT. If you use this code, please cite the article (see `CITATION.cff`).
