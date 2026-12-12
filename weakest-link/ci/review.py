"""Human-review hand-offs for the unattended runner.

Sheets for people are written to $WL_DATA/publish/ (the runner commits them to the private data repo's
review/ folder). Completed files come back through $WL_DATA/review/.

  sheets      Breach-linkage review sheet (no posture values) and the 300-match domain check sheet
  precision   Share of checked domain matches marked correct (review/domain_check_done.csv)
  coding      Publish the notice coding sheets for coder 1 and coder 2
  kappa       Cohen's kappa from review/coding_c1_done.csv and review/coding_c2_done.csv
  results     Copy aggregates, generated LaTeX, figures and PDFs to $WL_DATA/publish/results/

Usage  python3 -m ci.review sheets|precision|coding|kappa|results
"""
import shutil
import sys

import pandas as pd

from common import CFG, DATA, ROOT

PUB, REV, FR, LINK = DATA / "publish", DATA / "review", DATA / "frames", DATA / "link"
HEALTH = ("small_dental", "small_medical", "large_healthcare")
N_CHECK = 300


def sheets():
    PUB.mkdir(parents=True, exist_ok=True)
    shutil.copy(LINK / "review_sheet.csv", PUB / "link_review_sheet.csv")
    s = pd.read_csv(FR / "sample.csv", dtype=str)
    h = s[s["stratum"].isin(HEALTH) & (s["method"] == "generated")]
    pick = h.sample(n=min(N_CHECK, len(h)), random_state=CFG["study"]["seed"])
    cols = [c for c in ("frame_id", "stratum", "name", "addr", "city", "state", "zip", "phone10", "domain") if c in pick]
    out = pick[cols].copy()
    out["correct"] = ""
    out.to_csv(PUB / "domain_check.csv", index=False)
    print(f"review sheets: {len(pd.read_csv(PUB / 'link_review_sheet.csv'))} candidate pairs, {len(out)} domains to check")


def precision():
    d = pd.read_csv(REV / "domain_check_done.csv", dtype=str)
    v = d["correct"].fillna("").str.strip().str.upper().str[:1]
    if not v.isin(["Y", "N"]).all():
        sys.exit("domain_check_done.csv: every row needs correct = Y or N")
    p = float((v == "Y").mean())
    (DATA / "analysis").mkdir(exist_ok=True)
    (DATA / "analysis" / "domain_precision.txt").write_text(f"{p:.4f}\n")
    print(f"domain precision {p:.3f} (n={len(v)})")


def coding():
    PUB.mkdir(parents=True, exist_ok=True)
    for f in ("coding_c1.csv", "coding_c2.csv"):
        shutil.copy(LINK / f, PUB / f)


def kappa():
    from link.code_notices import kappa as k
    k(REV / "coding_c1_done.csv", REV / "coding_c2_done.csv")


def results():
    dst = PUB / "results"
    if dst.exists():
        shutil.rmtree(dst)
    for src, name in ((ROOT / "outputs" / "aggregates", "aggregates"), (ROOT / "manuscript" / "generated", "generated"),
                      (ROOT / "manuscript" / "figures", "figures")):
        if src.exists():
            shutil.copytree(src, dst / name)
    for pdf in ("manuscript.pdf", "cover_letter.pdf", "highlights.txt"):
        p = ROOT / "submission" / pdf
        if p.exists():
            shutil.copy(p, dst / pdf)
    for f in ("kappa.csv", "disagreements.csv"):
        if (LINK / f).exists():
            shutil.copy(LINK / f, dst / f)
    print(f"results packaged: {sorted(p.name for p in dst.iterdir())}")


if __name__ == "__main__":
    {"sheets": sheets, "precision": precision, "coding": coding, "kappa": kappa, "results": results}.get(
        sys.argv[1] if len(sys.argv) > 1 else "", lambda: sys.exit(__doc__))()
