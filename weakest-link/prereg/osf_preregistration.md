# The Weakest Link — OSF Pre-registration

Template: OSF Preregistration. Frozen copy of the registered text. Registration: https://osf.io/8wx7b (DOI 10.17605/OSF.IO/8WX7B), submitted 2026-12-11.

## Study information

**Title.** The Weakest Link: External Security Posture of Small Defense Contractors and Dental/Medical Practices as a National-Security Supply-Chain Risk

**Authors.** Alvand Kiumarsi, CMurk. alvand@cmurk.org. ORCID 0009-0001-0400-635X.

**Description.** We measure the externally observable security posture of small defense contractors, small dental practices, small medical practices and small non-defense businesses, and compare them with large defense contractors and large healthcare organizations. All data come from public sources and passive observation. We then test whether posture is associated with hacking or IT breaches reported to the HHS Office for Civil Rights and the California Attorney General. We also test whether small practices serving military communities have posture no better than comparable practices elsewhere. Organizations in these groups hold defense program information and servicemember PII and PHI. The study tests whether that data is protected worse than in large organizations. It makes no claim that any breach led to espionage, and no claim that the posture-to-breach validation approach is new.

**Research questions.**

- RQ1: Do small defense contractors and small dental and medical practices have measurably weaker external security posture than large organizations?
- RQ2: Does external posture predict breaches in these groups?
- RQ3: Do practices serving military communities hold national-security-relevant data under protection no stronger than comparable practices?

**Hypotheses.** PWI is the Posture Weakness Index, defined under Variables; higher means weaker.

- **H1a:** Small defense contractors have a higher mean PWI than large defense contractors (directional).
- **H1b:** Small dental practices have a higher mean PWI than large healthcare organizations (directional).
- **H1c:** Small medical practices have a higher mean PWI than large healthcare organizations (directional).
- **H2:** Among frame organizations, a higher historical PWI before the index date is associated with higher odds of a later in-scope hacking/IT breach (directional, OR per SD > 1).
- **H2-P (confirmatory replication, outside the correction family):** A higher PWI at snapshot T0 is associated with a higher probability of an in-scope breach reported within 12 months of T0 (directional).
- **H3:** Small practices within 10 miles of a DoD installation do not have better posture than small practices more than 25 miles from any installation. Tested as non-superiority: H0 is that military-serving practices have a PWI lower by at least 0.2 SD; H3 is supported if that H0 is rejected (one-sided, Holm-adjusted). Two one-sided equivalence tests (±0.2 SD) and a superiority test are reported as secondary.

## Design plan

**Study type.** Observational study: data are collected from organizations without any manipulation.

**Blinding.** No blinding is involved in this study. Breach linkage review is done before posture values are joined to the linkage file, so reviewers deciding whether a breach record matches an organization cannot see its posture.

**Study design.** Three components share one sampling frame:

1. A cross-sectional posture measurement of six strata at snapshot T0: small defense, large defense, small dental, small medical, large healthcare, and other small businesses (comparator).
2. A retrospective matched case-control study. Cases are frame organizations with an in-scope breach first reported from 1 January 2021 to the data-freeze date. Up to 4 controls per case are matched on stratum, state, size class and email platform.
3. A prospective cohort: every organization measured at T0 is followed for 12 months for new in-scope breach listings.

**Randomization.** Organizations are drawn by simple random sampling within each stratum, using a fixed seed (20261209) recorded in the repository. Small practices within 10 miles of a DoD installation are oversampled to at least 1,500, with sampling weights reported for descriptive estimates.

## Sampling plan

**Existing data.** Registration prior to creation of data. No posture data has been collected. Frames and breach lists are existing public records, but they have not been joined to each other or to any posture measure.

**Explanation of existing data.** The author has browsed the public HHS OCR and California AG breach lists in general terms. He has not linked them to any frame organization or computed any statistic involving them. The author's MSP (intSignal) holds operational data on its own customers; none of it is used in this study.

**Data collection procedures.**

- **Frames:** SAM.gov entity extract (small-business flag, NAICS, entity URL); USASpending.gov DoD prime awards and subawards, FY2021–FY2026; NPPES Type 2 NPIs with dental and physician-group taxonomies; the CMS Doctors and Clinicians file (group size); the CMS hospital list; state dental and medical license boards (to confirm active licensure); MIRTA installation boundaries (DISDI).
- **Military-serving secondary flag:** United Concordia TRICARE Dental Program network directory and TRICARE regional network directories. Collected only where the directory's terms of use permit automated access; otherwise a manual random sample of 500.
- **Domain discovery:** SAM.gov URLs are used as given. Healthcare domains are confirmed only when the homepage shows the same practice name plus the same street address or phone number. A random 300 matches are checked by hand to estimate precision.
- **Posture measurement:** public DNS queries, robots.txt plus one homepage request per candidate domain (the same request used for domain confirmation supplies indicators 5, 6 and 8 and the header part of indicator 7), Shodan InternetDB (free for non-commercial use, refreshed weekly by Shodan), Certificate Transparency logs, endoflife.date, and the CISA KEV catalog. There are no port scans, vulnerability checks, path enumeration or login attempts. Domain confirmation and all posture measurement for all strata run in one interleaved window of no more than 14 days, ending at T0.
- **Breach outcomes:** the HHS OCR breach portal and the California AG data breach list, including notice letters. The retrospective pull runs from 1 January 2021 to the freeze date. Prospective pulls run monthly for 12 months after T0.

**Sample size.** Targets: 5,000 small defense; 1,000 large defense; 5,000 small dental; 5,000 small medical; 1,000 large healthcare; 5,000 other small. All targets apply after domain confirmation. If a stratum's frame is smaller than its target, the whole frame is used.

**Sample size rationale.**

- H1: n = 5,000 versus 1,000 detects d ≈ 0.11 at 80% power with one-sided α = 0.01, the strictest Holm step.
- H2: with 1:4 matching and an assumed within-set PWI variance of 0.64, about 75 cases detect an OR of 1.5 per SD and about 180 detect an OR of 1.3.
- H3: n = 1,500 versus 3,500 gives over 99% power for the non-superiority margin of −0.2 SD if the true difference is 0.
- H2-P: an expected base rate of about 0.1% a year gives roughly 20 events. It is underpowered and is reported as a replication only.

**Stopping rule.** Collection stops when every stratum reaches its target or its frame is exhausted. The retrospective case set closes at the freeze date. The prospective window closes exactly 12 months after T0. No interim confirmatory test is run.

## Variables

**Manipulated variables.** None.

**Measured variables: posture indicators** (each binary, 1 = weakness):

1. No SPF record.
2. SPF permissive (`+all`, `?all`, or no `all` mechanism) or over 10 DNS lookups.
3. No DMARC record at `_dmarc.<domain>`.
4. DMARC policy `p=none`.
5. No working HTTPS on the primary site.
6. Certificate on the primary site invalid, expired or hostname-mismatched.
7. End-of-life software: an organization-attributed host tagged by InternetDB as an end-of-life product or operating system, or a Server or X-Powered-By version on the primary site past its end-of-life date (endoflife.date) as of T0.
8. No Strict-Transport-Security header on the primary site.
9. RDP exposed on an organization-attributed IP (InternetDB open ports).
10. SMB, Telnet, or a database service (MySQL, MSSQL, PostgreSQL, MongoDB, Redis, Elasticsearch) exposed on an organization-attributed IP (InternetDB open ports).
11. A remote-access or VPN portal (Fortinet, Ivanti/Pulse, Citrix, SonicWall, Palo Alto GlobalProtect) exposed on a host whose InternetDB CVE list includes a CVE in the CISA KEV catalog.
12. Any CVE in InternetDB's list for an organization-attributed IP that appears in the CISA KEV catalog as of T0.

**IP attribution.** An IP counts only if it comes from the organization's A or MX records or from CT-log subdomains. It is excluded if InternetDB tags it as CDN or cloud, or lists more than 20 unrelated hostnames on it.

**Other measured variables:**

- DKIM detected via common selectors (descriptive only, not in the PWI).
- Stratum; military-serving status (distance to the nearest MIRTA boundary, in miles); TRICARE network membership where collected.
- Covariates: state; email platform (Microsoft 365, Google Workspace, other); website hosting type; domain age (RDAP); log total DoD obligations (defense strata).
- Breach outcome: an in-scope breach, defined as HHS type Hacking/IT Incident, or a California AG notice describing unauthorized network, system or email access.
- Data types in California AG notices: SSN; health or medical; health insurance or member ID; financial account; driver's license or passport; military or DoD identifier.

**Indices.**

- **PWI** = (number of indicators scored 1) ÷ (number of indicators observed), computed only when at least 9 of 12 are observed. Weights are equal.
- **Historical PWI** (for H2) uses the web indicators 5–8, reconstructed from the latest homepage capture within 180 days before the index date in the Internet Archive Wayback Machine (Common Crawl when Wayback has none): HTTPS use, HSTS, and Server/X-Powered-By end-of-life status from the archived response, and certificate validity on the index date from CT logs. Computed only when at least 3 of 4 are observed. Historical DNS and exposure data are not freely available, so indicators 1–4 and 9–12 are not part of H2.
- **Subscores:** email (1–4), web (5–8), exposure (9–12).

## Analysis plan

**Statistical models.**

- **H1a–H1c:** fractional logit (quasi-binomial GLM, logit link) of PWI on stratum, adjusted for state, email platform, hosting type and log domain age, with HC3 robust standard errors. The contrasts are small defense vs large defense, small dental vs large healthcare, and small medical vs large healthcare. Reported as adjusted mean differences, Cohen's d and 95% CIs.
- **H2:** conditional logistic regression of case status on standardized historical PWI, stratified by matched set. Reported as an OR per SD with a 95% CI, and AUC.
- **H2-P:** logistic regression of an in-scope breach within 12 months on standardized T0 PWI, with stratum fixed effects. Firth correction is used if there are fewer than 10 events per parameter.
- **H3:** the H1 model restricted to small dental and small medical practices, comparing military-serving (≤10 miles) with non-military-serving (>25 miles), plus a practice-type covariate. The confirmatory test is the one-sided non-superiority test of the average marginal difference against a margin of −0.2 SD of PWI in the analytic sample; TOST (±0.2 SD) and the superiority test are secondary.

**Transformations.** PWI is standardized (z-scored) for H2 and H2-P, using the control distribution and the full T0 sample respectively. Domain age and DoD obligations are log-transformed.

**Inference criteria.**

- H1a, H1b, H1c, H2 and H3 form one family, Holm-corrected at familywise α = 0.05. H1 and H2 tests are one-sided in the predicted direction. For H3, the non-superiority test enters the Holm family.
- H2-P is tested one-sided at α = 0.05, outside the family.
- Conclusions rest on effect sizes and CIs; a non-significant result is reported as such, never as evidence of no effect except through H3's non-superiority test.

**Data exclusion.** Excluded: organizations without a confirmed domain; parked or for-sale domains; platform subpages; government entities; duplicates (one kept per domain). Breaches not in scope (theft, loss, paper, unauthorized internal access) are excluded from H2 and H2-P. Every exclusion is counted and reported by stratum.

**Missing data.** There is no imputation. PWI requires at least 9 of 12 indicators observed, and historical PWI at least 3 of 4. Cases without a qualifying historical snapshot are dropped from H2 and counted. Missing domain age is set to the median with a missing-indicator covariate; states with fewer than 30 organizations in a model are pooled into census regions; design columns that are constant or collinear are dropped. Near-base top-up practices are excluded from H1 and included in H3. Organizations with no attributable IP score 0 on exposure indicators, are flagged, and are removed in a robustness check.

**Robustness checks (pre-specified, not confirmatory):** drop each indicator subscore in turn; exclude organizations with no attributable IP; military radius of 5 and 25 miles; defense size defined by contracting officers' size determinations on DoD prime awards alone; large healthcare limited to hospital systems; H2 limited to linkages confirmed by an independent second reviewer.

**Exploratory analyses:**

- Pairwise sector contrasts among the four small strata.
- Per-indicator prevalence by stratum, including DKIM and raw VPN-portal exposure.
- A 2026 comparison of large-contractor DMARC with the 2018 Valimail and GCA figures.
- Defense-only H2.
- Data-type shares in California AG notices for near-base versus other breached practices, with Wilson intervals.
- Optional random-forest forecasting, reported only as exploratory and compared against prior work.

## Other

**Competing interests.** The author is founder, CEO, CFO and Secretary of INTSIGNA (dba intSignal), a managed IT, cybersecurity, cloud and telecommunications services company, and founder of CMurk, a 501(c)(3) nonprofit that provides cybersecurity recovery, forensics and compliance help to under-resourced small businesses. The research is conducted under CMurk. No study data, organization list or organization-level finding will be shared with intSignal or used for commercial purposes.

**Ethics.** The units of analysis are organizations, and every input is a public record or a passive observation equivalent to ordinary website and email traffic. The author judges this to be non-human-subjects research; CMurk has no IRB. Individual names carried by solo practices are pseudonymized at ingestion. Results are published only as aggregates with every cell at n ≥ 10, and no organization, domain or IP address is named. Aggregate findings on exposed known-exploited vulnerabilities will be shared with CISA before publication.

**Data and code.** Code is public at github.com/Alvandk/Research/weakest-link. Aggregate tables (cells n ≥ 10) are released with the paper. Raw organization-level data is not shared, is reproducible from the public sources with the code, and is deleted 24 months after publication.

**Deviations.** Every deviation from this plan will be listed in the paper with its reason and the date of the decision. Where feasible, results under both the registered and the revised procedure will be reported. Analyses not described here will be labeled exploratory.

**Template.** OSF Preregistration (observational). Secondary-data items follow van den Akker et al. (2021), *Meta-Psychology* 5, https://doi.org/10.15626/MP.2020.2625.
