# Changes after registration (osf.io/8wx7b, code frozen at 6c8e5a9)

Every change made after the registration is listed here and reported in the manuscript.

| Date | Change | Reason | Effect on measures |
|---|---|---|---|
| 2026-12-11 | USASpending frame pulled with the recipient-aggregation endpoint (DoD contract obligations per recipient and fiscal year, split by small-business determination, plus subaward obligations) instead of award-level rows. | Award-level paging returns about 560,000 contract awards per month for DoD and could not finish within the collection window. | Same recipient set. The fallback size rule uses the share of a recipient's DoD prime obligations awarded under a small-business determination rather than the share of its awards. |
| 2026-12-11 | MIRTA boundaries taken from the DISDI MIRTA feature service listed on data.gov. | The HIFLD Open mirror named in the plan was retired. | None (same DISDI dataset). |
| 2026-12-11 | Long collection steps append results as they go and resume after interruption; collection runs as a series of scheduled jobs on GitHub-hosted runners (`ci/drive.py`). | Unattended collection within the registered window. | None. Each run's code commit is logged with its step. |
| 2026-12-13 | Candidate lists for the three healthcare strata extended in rank order after the first discovery pass (`collect.sample extend`), sized from each stratum's observed confirmation rate (7–9%). | The first pass (three times each target) confirmed far fewer healthcare domains than the targets; the registered stopping rule is to continue until the target is reached or the frame is exhausted. | None to measures. Small medical and large healthcare frames are used in full; per-stratum confirmation rates are reported. |
| 2026-12-14 | Certificate Transparency names read from crt.sh's public read-only database instead of its web search, with the web search as fallback; only names equal to or under the organization's domain are kept. | crt.sh's web search was returning errors and about 170 domains an hour, too slow for the window. | None: same crt.sh data. |
