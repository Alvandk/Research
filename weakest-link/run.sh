#!/usr/bin/env bash
# Pipeline runner. Each stage is idempotent; run them in order.
#   ./run.sh frames  SAM_ZIP NPPES_CSV DAC_CSV HOSPITAL_CSV MIRTA_GEOJSON
#   ./run.sh window                 # 14-day collection window: domains, DNS, RDAP, CT, Censys, KEV  -> T0
#   ./run.sh breaches               # HHS OCR + CA AG pulls
#   ./run.sh link                   # candidate pairs for manual review (frames + cases)
#   ./run.sh cases FREEZE_DATE      # after review: apply links, measure cases, match controls, history
#   ./run.sh analyze                # confirmatory, robustness, exploratory
#   ./run.sh paper                  # aggregates, LaTeX inputs, figures, PDF
#   ./run.sh prospective T0_DATE    # after the 12-month window closes
# Environment: WL_DATA (raw data dir, outside the repo), WL_PSEUDO_KEY, CENSYS_TOKEN, [CENSYS_ORG_ID], [NVD_API_KEY]
set -euo pipefail
cd "$(dirname "$0")"
D="${WL_DATA:-data}"
stage="${1:-}"; shift || true

case "$stage" in
  frames)
    python3 -m collect.frames_defense usaspending
    python3 -m collect.frames_defense sam "$1"
    python3 -m collect.frames_health "$2" "$3" "$4"
    python3 -m collect.military "$5"
    python3 -m collect.sample draw ;;
  window)
    python3 -m collect.domains "$D/frames/candidates.csv" --workers 16
    python3 -m collect.sample finalize
    S="$D/frames/sample.csv"
    python3 -m collect.posture_dns "$S"
    python3 -m collect.rdap "$S"
    python3 -m collect.exposure ct "$S"
    python3 -m collect.exposure resolve "$S"
    python3 -m collect.exposure censys "$S"
    python3 -m collect.exposure kev "$S"
    python3 -m collect.exposure score "$S"
    python3 -m analysis.build_dataset
    date -u +%F > "$D/analysis/T0_DATE" ;;
  breaches)
    python3 -m collect.breaches hhs
    python3 -m collect.breaches ca --since 2015-01-01 ;;
  link)
    python3 - <<'EOF'
import pandas as pd, os
D = os.environ.get("WL_DATA", "data")
parts = [pd.read_csv(f"{D}/frames/{f}", dtype=str) for f in ("defense_frame.csv", "other_small_frame.csv", "health_frame.csv")]
for p, pre in zip(parts, ("D-", "O-", "H-")):
    if pre == "H-":
        p["frame_id"] = "H-" + p["npi"].fillna("") + "-" + p["nname"].str[:20].str.replace(" ", "_") + "-" + p["state"]
    else:
        p["frame_id"] = pre + p["uei"]
cols = ["frame_id", "name", "dba", "addr", "address", "phone10", "url", "state", "city", "stratum"]
pd.concat(parts).reindex(columns=cols).to_csv(f"{D}/frames/all_frames.csv", index=False)
EOF
    python3 -m link.link_breaches candidates "$D/frames/all_frames.csv"
    echo "Review $D/link/review_sheet.csv (decision Y/N, in_scope_confirmed) as review_r1.csv and review_r2.csv" ;;
  cases)
    python3 -m link.link_breaches apply "$D/link/review_r1.csv" "$D/link/review_r2.csv"
    python3 - <<'EOF'
import pandas as pd, os
D = os.environ.get("WL_DATA", "data")
links = pd.read_csv(f"{D}/link/linked_breaches.csv", dtype=str)
fr = pd.read_csv(f"{D}/frames/all_frames.csv", dtype=str)
fr["addr"] = fr["addr"].fillna(fr["address"])
c = fr[fr["frame_id"].isin(links.loc[links["in_scope"] == "True", "frame_id"])].copy()
c.to_csv(f"{D}/frames/cases.csv", index=False)
EOF
    python3 -m collect.domains "$D/frames/cases.csv" --workers 8 --out "$D/frames/domains_cases.csv"
    python3 - <<'EOF'
import pandas as pd, os
D = os.environ.get("WL_DATA", "data")
c = pd.read_csv(f"{D}/frames/cases.csv", dtype=str).merge(pd.read_csv(f"{D}/frames/domains_cases.csv", dtype=str), on="frame_id")
c = c[c["domain"].fillna("") != ""]
c.to_csv(f"{D}/frames/cases_with_domains.csv", index=False)
EOF
    python3 -m collect.posture_dns "$D/frames/cases_with_domains.csv" --out "$D/posture/dns_cases.csv"
    python3 - <<'EOF'
import pandas as pd, os
D = os.environ.get("WL_DATA", "data")
dns = pd.read_csv(f"{D}/posture/dns_cases.csv", dtype=str)[["domain", "email_platform"]]
c = pd.read_csv(f"{D}/frames/cases_with_domains.csv", dtype=str).merge(dns, on="domain")
c.to_csv(f"{D}/analysis/cases_posture.csv", index=False)
EOF
    python3 -m analysis.match_controls "$1"
    python3 -m collect.censys_history pull "$D/analysis/matched_sets.csv" ;;
  analyze)
    python3 -m analysis.confirmatory retro
    python3 -m analysis.secondary
    [ -f "$D/link/coding_c1.csv" ] || python3 -m link.code_notices sheet ;;
  paper)
    WL_FINAL=1 python3 -m analysis.report outputs/aggregates manuscript/generated
    python3 -m figures.make_figures manuscript/figures
    cp manuscript/generated/highlights.txt submission/highlights.txt
    (cd manuscript && latexmk -pdf -interaction=nonstopmode main.tex >/dev/null && cp main.pdf ../submission/manuscript.pdf)
    (cd submission && latexmk -pdf -interaction=nonstopmode cover_letter.tex >/dev/null)
    echo "manuscript: submission/manuscript.pdf" ;;
  prospective)
    python3 -m collect.breaches hhs
    python3 -m collect.breaches ca --since "$1"
    echo "Link new records with './run.sh link' and review, then:"
    python3 -m analysis.confirmatory prospective "$1" ;;
  test)
    T="$(mktemp -d)"
    WL_DATA="$T" python3 tests/make_synthetic.py
    WL_DATA="$T" python3 -m analysis.build_dataset
    WL_DATA="$T" python3 -m analysis.confirmatory retro >/dev/null
    WL_DATA="$T" python3 -m analysis.confirmatory prospective 2027-01-31 >/dev/null
    WL_DATA="$T" python3 -m analysis.secondary
    WL_DATA="$T" python3 -m analysis.report "$T/out/aggregates" "$T/out/generated"
    WL_DATA="$T" python3 -m figures.make_figures "$T/out/figures"
    echo "synthetic pipeline OK ($T)" ;;
  *) sed -n 2,12p "$0"; exit 1 ;;
esac
