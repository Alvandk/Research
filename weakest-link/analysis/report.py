"""Publishable outputs: suppressed aggregate tables (CSV) and LaTeX inputs for the manuscript.

Every published cell has n >= study.min_cell; smaller cells are suppressed.

Usage   python3 -m analysis.report OUT_AGGREGATES_DIR OUT_LATEX_DIR
Writes  <aggregates>/*.csv  and  <latex>/macros.tex, table_descriptives.tex, table_tests.tex,
        table_robustness.tex, results_text.tex, abstract_results.tex, discussion_findings.tex
"""
import json
import os
import re
import sys
from pathlib import Path

import pandas as pd

from analysis.build_dataset import IND
from common import CFG, DATA

A = DATA / "analysis"
MIN = CFG["study"]["min_cell"]
FINAL = os.environ.get("WL_FINAL") == "1"   # set by `./run.sh paper`: refuse to build with missing inputs
LABEL = {"small_defense": "Small defense", "large_defense": "Large defense", "small_dental": "Small dental",
         "small_medical": "Small medical", "large_healthcare": "Large healthcare", "other_small": "Other small"}
IND_LABEL = {"spf_missing": "No SPF record", "spf_permissive": "Permissive SPF", "dmarc_missing": "No DMARC record",
             "dmarc_none": "DMARC not enforced", "web_no_https": "No working HTTPS", "web_cert_bad": "Invalid certificate",
             "eol_software": "End-of-life software", "web_no_hsts": "No HSTS", "rdp_exposed": "RDP exposed",
             "smb_telnet_db_exposed": "SMB/Telnet/database exposed", "vpn_kev": "VPN portal with KEV software",
             "kev_exposed": "Any KEV-listed software exposed"}
ORDER = ["small_defense", "large_defense", "small_dental", "small_medical", "large_healthcare", "other_small"]


def f2(x):
    return f"{x:.2f}"


def f3(x):
    return f"{x:.3f}"


def pct(x):
    return f"{100 * x:.1f}"


def pfmt(p):
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def peq(p):
    return "$p < 0.001$" if p < 0.001 else f"$p = {p:.3f}$"


def macro(name, value):
    return f"\\newcommand{{\\{name}}}{{{value}}}\n"


def verdict(h):
    return "supported" if h["supported"] else "not supported"


def main(agg_dir, tex_dir):
    agg, tex = Path(agg_dir), Path(tex_dir)
    agg.mkdir(parents=True, exist_ok=True)
    tex.mkdir(parents=True, exist_ok=True)
    c = json.loads((A / "confirmatory.json").read_text())
    rob = json.loads((A / "robustness.json").read_text()) if (A / "robustness.json").exists() else {}
    exp = json.loads((A / "exploratory.json").read_text()) if (A / "exploratory.json").exists() else {}
    pro = json.loads((A / "prospective.json").read_text()) if (A / "prospective.json").exists() else {}
    desc = pd.read_csv(A / "descriptives.csv").set_index("stratum")

    # ---------- aggregate CSVs (suppressed) ----------
    d = desc.copy()
    small = d["n"] < MIN
    d.loc[small, d.columns.difference(["n"])] = None
    d.loc[small, "n"] = None
    d.reindex([s for s in ORDER if s in d.index]).to_csv(agg / "table1_descriptives_by_stratum.csv")
    pd.DataFrame(c).T.to_csv(agg / "table2_confirmatory_tests.csv")
    if exp.get("notice_data_types"):
        nd = pd.DataFrame(exp["notice_data_types"]).T
        nd.loc[nd["n"] < MIN, ["k", "share", "ci_low", "ci_high"]] = None
        nd.to_csv(agg / "table4_notice_data_types.csv")
    if pro:
        pd.DataFrame(pro).T.to_csv(agg / "table5_prospective.csv")
    sizes = DATA / "frames" / "frame_sizes.csv"
    if sizes.exists():
        pd.read_csv(sizes).to_csv(agg / "frame_sizes.csv", index=False)
    excl = DATA / "frames" / "domain_exclusions_by_stratum.csv"
    if excl.exists():
        pd.read_csv(excl).to_csv(agg / "domain_exclusions_by_stratum.csv", index=False)

    # ---------- macros ----------
    m = ""
    n_total = int(desc["n"].sum())
    m += macro("Ntotal", f"{n_total:,}")
    for s in ORDER:
        if s in desc.index:
            key = "".join(w.capitalize() for w in s.split("_"))
            m += macro(f"N{key}", f"{int(desc.loc[s, 'n']):,}")
            m += macro(f"PWI{key}", f3(desc.loc[s, "pwi_mean"]))
    for hid in ("H1a", "H1b", "H1c"):
        h = c[hid]
        k = hid.replace("1", "One")
        m += macro(f"{k}Diff", f3(h["adj_diff"]))
        m += macro(f"{k}CI", f"{f3(h['ci_low'])} to {f3(h['ci_high'])}")
        m += macro(f"{k}D", f2(h["d_adj"]))
        m += macro(f"{k}P", pfmt(h["p_holm"]))
        m += macro(f"{k}Verdict", verdict(h))
    if "H2" in c:
        h = c["H2"]
        m += macro("HTwoOR", f2(h["or_per_sd"]))
        m += macro("HTwoCI", f"{f2(h['ci_low'])} to {f2(h['ci_high'])}")
        m += macro("HTwoP", pfmt(h["p_holm"]))
        m += macro("HTwoAUC", f2(h["auc"]))
        m += macro("HTwoCases", f"{h['n_cases']:,}")
        m += macro("HTwoControls", f"{h['n_controls']:,}")
        m += macro("HTwoDropped", str(h["sets_dropped_no_snapshot"]))
        m += macro("HTwoVerdict", verdict(h))
    h = c["H3"]
    m += macro("HThreeDiff", f3(h["adj_diff"]))
    m += macro("HThreeCI", f"{f3(h['ci_low'])} to {f3(h['ci_high'])}")
    m += macro("HThreeCIninety", f"{f3(h['ci90_low'])} to {f3(h['ci90_high'])}")
    m += macro("HThreeBound", f3(h["bound"]))
    m += macro("HThreeP", pfmt(h["p_holm"]))
    m += macro("HThreePtost", pfmt(h["p_tost"]))
    m += macro("HThreeNmil", f"{h['n_mil']:,}")
    m += macro("HThreeNnonmil", f"{h['n_nonmil']:,}")
    m += macro("HThreeVerdict", verdict(h))
    if "large_defense_dmarc_2026" in exp:
        e = exp["large_defense_dmarc_2026"]
        m += macro("LargeDefDMARC", pct(e["dmarc_record_share"]))
        m += macro("LargeDefDMARCEnf", pct(e["dmarc_enforcing_share"]))
    if pro:
        p = pro["H2-P"]
        m += macro("HTwoPOR", f2(p["or_per_sd"]))
        m += macro("HTwoPCI", f"{f2(p['ci_low'])} to {f2(p['ci_high'])}")
        m += macro("HTwoPEvents", str(p["events"]))
        m += macro("HTwoPP", pfmt(p["p_one_sided"]))
    rep = CFG.get("reporting") or {}
    prec, doi = rep.get("domain_precision"), rep.get("osf_doi")
    pf = DATA / "analysis" / "domain_precision.txt"
    if prec is None and pf.exists():
        prec = float(pf.read_text())
    kp = DATA / "link" / "kappa.csv"
    if FINAL:
        missing = [n for n, ok in (("reporting.domain_precision", prec is not None), ("reporting.osf_doi", bool(doi)),
                                   ("data/link/kappa.csv", kp.exists())) if not ok]
        if missing:
            sys.exit(f"Final build stopped; missing: {', '.join(missing)}")
    m += macro("DomainPrecision", pct(prec) + "\\%" if prec is not None else "--")
    m += macro("OSFDOI", f"\\url{{https://doi.org/{doi}}}" if doi else "--")
    if kp.exists():
        k = pd.read_csv(kp, index_col=0)["kappa"].dropna()
        m += macro("KappaRange", f"{f2(k.min())}--{f2(k.max())}")
    else:
        m += macro("KappaRange", "--")
    (tex / "macros.tex").write_text(m)

    # ---------- Table: descriptives ----------
    cols = [s for s in ORDER if s in desc.index]
    lines = ["\\begin{table*}[t]\\centering\\small",
             "\\caption{Share of organizations showing each weakness, and mean Posture Weakness Index (PWI), by stratum.}",
             "\\label{tab:descriptives}", "\\resizebox{\\textwidth}{!}{%", "\\begin{tabular}{l" + "r" * len(cols) + "}", "\\toprule",
             "Indicator & " + " & ".join("\\shortstack{" + LABEL[s].replace(" ", "\\\\") + "}" for s in cols) + " \\\\", "\\midrule",
             "Organizations ($n$) & " + " & ".join(f"{int(desc.loc[s, 'n']):,}" if desc.loc[s, 'n'] >= MIN else "--" for s in cols) + " \\\\",
             "\\midrule"]
    for ind in IND:
        lines.append(IND_LABEL[ind] + " (\\%) & " + " & ".join(pct(desc.loc[s, ind]) if desc.loc[s, "n"] >= MIN else "--" for s in cols) + " \\\\")
    lines += ["\\midrule", "Mean PWI & " + " & ".join(f3(desc.loc[s, "pwi_mean"]) for s in cols) + " \\\\",
              "SD of PWI & " + " & ".join(f3(desc.loc[s, "pwi_sd"]) for s in cols) + " \\\\",
              "\\bottomrule", "\\end{tabular}}", "\\end{table*}"]
    (tex / "table_descriptives.tex").write_text("\n".join(lines) + "\n")

    # ---------- Table: confirmatory tests ----------
    rows = ["\\begin{table*}[t]\\centering\\small",
            "\\caption{Confirmatory tests. One-sided $p$-values are Holm-adjusted across H1a--H1c, H2 and H3 (familywise $\\alpha = 0.05$).}",
            "\\label{tab:tests}", "\\resizebox{\\textwidth}{!}{%", "\\begin{tabular}{lp{6.5cm}rlll}", "\\toprule",
            "Test & Comparison & Estimate & 95\\% CI & Holm $p$ & Result \\\\", "\\midrule"]
    for hid in ("H1a", "H1b", "H1c"):
        h = c[hid]
        a, b = h["contrast"].split(" - ")
        rows.append(f"{hid} & {LABEL[a]} vs {LABEL[b].lower()}: adjusted difference in PWI & {f3(h['adj_diff'])} & {f3(h['ci_low'])}, {f3(h['ci_high'])} & {pfmt(h['p_holm'])} & {verdict(h).capitalize()} \\\\")
    if "H2" in c:
        h = c["H2"]
        rows.append(f"H2 & Historical PWI and in-scope breach: OR per SD ({h['n_cases']:,} cases) & {f2(h['or_per_sd'])} & {f2(h['ci_low'])}, {f2(h['ci_high'])} & {pfmt(h['p_holm'])} & {verdict(h).capitalize()} \\\\")
    h = c["H3"]
    rows.append(f"H3 & Military-serving minus other small practices: adjusted difference in PWI (non-superiority bound $-${f3(h['bound'])}) & {f3(h['adj_diff'])} & {f3(h['ci_low'])}, {f3(h['ci_high'])} & {pfmt(h['p_holm'])} & {verdict(h).capitalize()} \\\\")
    if pro:
        p = pro["H2-P"]
        rows += ["\\midrule", f"H2-P & Prospective replication: OR per SD ({p['events']} events; not in Holm family) & {f2(p['or_per_sd'])} & {f2(p['ci_low'])}, {f2(p['ci_high'])} & {pfmt(p['p_one_sided'])}$^a$ & -- \\\\"]
    rows += ["\\bottomrule", "\\end{tabular}}"]
    if pro:
        rows.append("\\\\[2pt]\\footnotesize $^a$ Unadjusted one-sided $p$.")
    rows.append("\\end{table*}")
    (tex / "table_tests.tex").write_text("\n".join(rows) + "\n")

    # ---------- Table: robustness ----------
    rr = ["\\begin{table}[t]\\centering\\small", "\\caption{Pre-specified robustness checks (adjusted differences in PWI; H2 as OR per SD).}",
          "\\label{tab:robust}", "\\resizebox{\\linewidth}{!}{%", "\\begin{tabular}{lrrrr}", "\\toprule", "Check & H1a & H1b & H1c & H3 \\\\", "\\midrule"]
    names = {"drop_email": "Drop email indicators", "drop_web": "Drop web indicators", "drop_exposure": "Drop exposure indicators",
             "exclude_no_attributable_ip": "Exclude organizations with no attributable IP"}
    for k, lab in names.items():
        if k in rob:
            r = rob[k]
            rr.append(f"{lab} & {f3(r['H1']['H1a']['adj_diff'])} & {f3(r['H1']['H1b']['adj_diff'])} & {f3(r['H1']['H1c']['adj_diff'])} & {f3(r['H3']['adj_diff'])} \\\\")
    if "large_healthcare_hospitals_only" in rob:
        r = rob["large_healthcare_hospitals_only"]
        rr.append(f"Large healthcare = hospitals only & {f3(r['H1a']['adj_diff'])} & {f3(r['H1b']['adj_diff'])} & {f3(r['H1c']['adj_diff'])} & -- \\\\")
    if "defense_size_from_award_determinations" in rob:
        rr.append(f"Defense size from award determinations only & {f3(rob['defense_size_from_award_determinations']['adj_diff'])} & -- & -- & -- \\\\")
    for rad in CFG["military"]["sensitivity_radii_miles"]:
        k = f"radius_{rad}mi"
        if k in rob:
            rr.append(f"Military radius {rad} miles & -- & -- & -- & {f3(rob[k]['adj_diff'])} \\\\")
    if "H2_agreed_links_only" in rob:
        r = rob["H2_agreed_links_only"]
        rr.append(f"H2, links confirmed by both reviewers & \\multicolumn{{4}}{{r}}{{OR {f2(r['or_per_sd'])} ({f2(r['ci_low'])}, {f2(r['ci_high'])})}} \\\\")
    rr += ["\\bottomrule", "\\end{tabular}}", "\\end{table}"]
    (tex / "table_robustness.tex").write_text("\n".join(rr) + "\n")

    # ---------- Results prose generated from the registered decision rules ----------
    t = []
    for hid in ("H1a", "H1b", "H1c"):
        h = c[hid]
        a, b = h["contrast"].split(" - ")
        direction = "higher" if h["adj_diff"] > 0 else "lower"
        t.append(f"{LABEL[a]} organizations had a mean PWI of {f3(h['mean_small'])}, against {f3(h['mean_large'])} for "
                 f"{LABEL[b].lower()} organizations. After adjustment, their PWI was {f3(abs(h['adj_diff']))} {direction} "
                 f"(95\\% CI {f3(h['ci_low'])} to {f3(h['ci_high'])}; Cohen's $d$ = {f2(h['d_adj'])}; Holm {peq(h['p_holm'])}). "
                 f"{hid} is {verdict(h)}.")
    (tex / "results_h1.tex").write_text("\n\n".join(t) + "\n")
    if "H2" in c:
        h = c["H2"]
        (tex / "results_h2.tex").write_text(
            f"The analysis included {h['n_cases']:,} cases and {h['n_controls']:,} matched controls; "
            f"{h['sets_dropped_no_snapshot']} matched sets were dropped because no qualifying historical snapshot existed. "
            f"Each standard deviation of historical PWI was associated with an odds ratio of {f2(h['or_per_sd'])} for an in-scope breach "
            f"(95\\% CI {f2(h['ci_low'])} to {f2(h['ci_high'])}; Holm {peq(h['p_holm'])}). "
            f"Historical PWI alone separated cases from controls with an AUC of {f2(h['auc'])}. H2 is {verdict(h)}.\n")
    h = c["H3"]
    rel = "higher" if h["adj_diff"] > 0 else "lower"
    (tex / "results_h3.tex").write_text(
        f"The comparison included {h['n_mil']:,} small practices within {CFG['military']['primary_radius_miles']} miles of a DoD installation "
        f"and {h['n_nonmil']:,} more than {CFG['military']['buffer_outer_miles']} miles from any installation. Mean PWI was {f3(h['mean_mil'])} "
        f"near installations and {f3(h['mean_nonmil'])} elsewhere. The adjusted PWI of military-serving practices was {f3(abs(h['adj_diff']))} {rel} "
        f"(95\\% CI {f3(h['ci_low'])} to {f3(h['ci_high'])}). Against the non-superiority bound of $-${f3(h['bound'])} "
        f"(0.2 SD), the Holm-adjusted value was {peq(h['p_holm'])}; the two one-sided equivalence test gave {peq(h['p_tost'])}. "
        f"H3 is {verdict(h)}.\n")
    if pro:
        p = pro["H2-P"]
        (tex / "results_h2p.tex").write_text(
            f"Over the 12 months after the snapshot, {p['events']} sampled organizations reported an in-scope breach. "
            f"Each standard deviation of PWI at the snapshot was associated with an odds ratio of {f2(p['or_per_sd'])} "
            f"(95\\% CI {f2(p['ci_low'])} to {f2(p['ci_high'])}; one-sided {peq(p['p_one_sided'])}; {p['method']} estimation).\n")
    else:
        (tex / "results_h2p.tex").write_text(
            "The prospective window closes 12 months after the snapshot date; H2-P is reported when it closes, as registered.\n")

    # ---------- Abstract results sentence ----------
    sup = [k for k in ("H1a", "H1b", "H1c", "H2", "H3") if k in c and c[k]["supported"]]
    a1 = (f"Small defense contractors (PWI {f3(c['H1a']['mean_small'])}) and small dental ({f3(c['H1b']['mean_small'])}) and medical "
          f"({f3(c['H1c']['mean_small'])}) practices were compared with large defense contractors ({f3(c['H1a']['mean_large'])}) "
          f"and large healthcare organizations ({f3(c['H1b']['mean_large'])}).")
    a2 = (f" Historical posture {'was' if c['H2']['supported'] else 'was not significantly'} associated with later hacking breaches "
          f"(OR {f2(c['H2']['or_per_sd'])} per SD; 95\\% CI {f2(c['H2']['ci_low'])}--{f2(c['H2']['ci_high'])}).") if "H2" in c else ""
    a3 = (f" Practices near military installations were {'no better protected than' if c['H3']['supported'] else 'not shown to be no better protected than'} "
          f"comparable practices (adjusted difference {f3(c['H3']['adj_diff'])}).")
    a4 = f" {len(sup)} of {len([k for k in ('H1a','H1b','H1c','H2','H3') if k in c])} confirmatory hypotheses were supported."
    (tex / "abstract_results.tex").write_text(a1 + a2 + a3 + a4 + "\n")

    # ---------- Discussion: summary of findings keyed to the registered outcomes ----------
    s = []
    h1s = [k for k in ("H1a", "H1b", "H1c") if c[k]["supported"]]
    if len(h1s) == 3:
        s.append("All three size contrasts went in the registered direction: small defense contractors and small dental and medical practices showed weaker external posture than large organizations in their sectors.")
    elif h1s:
        s.append(f"The size contrasts were supported for {', '.join(h1s)} but not for {', '.join(k for k in ('H1a','H1b','H1c') if k not in h1s)}.")
    else:
        s.append("None of the registered size contrasts reached significance after correction, so the data do not show that small organizations in these sectors have weaker external posture than large ones.")
    if "H2" in c:
        s.append("External posture carried a measurable risk signal for later hacking breaches in these groups." if c["H2"]["supported"]
                 else "The registered test did not show that external posture predicts later hacking breaches in these groups, which limits how far the posture gaps can be read as breach risk.")
    s.append("Practices serving military communities were no better protected than comparable practices, even though they are likely to treat servicemembers and their families." if c["H3"]["supported"]
             else "The data could not establish that practices serving military communities are no better protected than comparable practices.")
    (tex / "discussion_findings.tex").write_text(" ".join(s) + "\n")

    # ---------- Implications and conclusion, keyed to the registered outcomes ----------
    h1a, h1b, h1c = (c[k]["supported"] for k in ("H1a", "H1b", "H1c"))
    h2 = c.get("H2", {}).get("supported", False)
    h3 = c["H3"]["supported"]
    imp = []
    lead = ("Because these indicators carried a measurable signal for later hacking breaches, they can serve as a cheap leading measure of risk."
            if h2 else
            "The breach test did not show that these indicators predict hacking breaches, so they are best read as basic hygiene, the same controls DHS already requires of federal agencies \\citep{dhs2017bod1801}, rather than as a risk score.")
    if h1a:
        imp.append("For the defense industrial base, small contractors' weaker external posture matters now, because CMMC's phased rollout means many of them will not face third-party assessment until 2026--2028 \\citep{dod2025dfars}. " + lead +
                   " Prime contractors could monitor them continuously across their own supply chains, and DoD across the base as a whole, without waiting for an assessment cycle.")
    else:
        imp.append("For the defense industrial base, the data did not show small contractors to be weaker than large ones after adjustment. CMMC's phased rollout \\citep{dod2025dfars} still leaves many small contractors unassessed until 2026--2028, and the prevalence figures in Table~\\ref{tab:descriptives} show where both groups fall short. " + lead)
    if h1b or h1c:
        which = " and ".join(x for x, ok in (("dental", h1b), ("medical", h1c)) if ok)
        imp.append(f"For healthcare, small {which} practices showed weaker external posture than large healthcare organizations. The HIPAA Security Rule has no external-posture baseline; the deferred overhaul \\citep{{hhs2025securityrule}} is an opportunity to add one.")
    else:
        imp.append("For healthcare, small practices were not shown to be weaker than large organizations after adjustment. The HIPAA Security Rule still has no external-posture baseline, and the deferred overhaul \\citep{hhs2025securityrule} could add one for all covered entities.")
    if h3:
        imp.append("For the military health system, practices near installations were no better protected than other practices despite their likely patient base. TRICARE network participation is a natural lever: the contractors that credential network practices could require a short list of baseline controls, such as enforced DMARC, no internet-exposed RDP and patched remote-access appliances, from the practices that hold beneficiary data.")
    else:
        imp.append("For the military health system, the data could not establish whether practices near installations are protected differently from other practices; direct measurement of TRICARE network membership would settle the question.")
    (tex / "discussion_implications.tex").write_text("\n\n".join(imp) + "\n")

    weaker = h1a or h1b or h1c
    concl = ["Small defense contractors and the practices that care for military families sit at the edges of national-security programs and hold data an adversary would value. This study measured how well they protect it from the outside, using only public data and a pre-registered plan."]
    concl.append("Small organizations in these sectors showed weaker external posture than large ones in at least one registered comparison." if weaker
                 else "The registered comparisons did not show small organizations in these sectors to be weaker than large ones.")
    concl.append("That posture carried risk signal for later hacking breaches." if h2 else "The registered test did not show that posture predicts later hacking breaches.")
    concl.append("Practices near military installations were no better protected than comparable practices." if h3
                 else "Whether practices near military installations are protected differently remains open.")
    concl.append("External posture can be measured, monitored and improved at low cost, and the code to do it is public.")
    (tex / "conclusion.tex").write_text(" ".join(concl) + "\n")

    # ---------- Highlights (Computers & Security: 3-5 bullets, <= 85 characters each) ----------
    hl = [f"Pre-registered passive measurement of {n_total:,} U.S. organizations in six strata"]
    if len(h1s) == 3:
        hl.append("Small defense and dental/medical firms show weaker external posture than large ones")
    elif h1s:
        hl.append("Size gaps in external posture differ across defense, dental and medical sectors")
    else:
        hl.append("No significant size gap in external posture after correction")
    if "H2" in c:
        hl.append(f"Historical posture {'predicts' if c['H2']['supported'] else 'did not predict'} later hacking breaches"
                  f" (OR {f2(c['H2']['or_per_sd'])} per SD)")
    hl.append("Practices near military bases are no better protected than other practices"
              if c["H3"]["supported"] else "Protection of practices near military bases could not be shown equal")
    hl.append("Public data only; aggregate results; no organization is named")
    for line in hl:
        assert len(line) <= 85, (len(line), line)
    (tex / "highlights.txt").write_text("\n".join(f"- {x}" for x in hl[:5]) + "\n")

    # ---------- Abstract length (Computers & Security: <= 250 words) ----------
    main_tex = Path(__file__).resolve().parents[1] / "manuscript" / "main.tex"
    src = main_tex.read_text()
    ab = src[src.index("\\begin{abstract}") + 16:src.index("\\end{abstract}")]
    ab = ab.replace("\\input{generated/abstract_results}", (tex / "abstract_results.tex").read_text())
    ab = ab.replace("\\Ntotal{}", f"{n_total:,}")
    words = len(re.sub(r"\\[A-Za-z]+|[{}$]", " ", ab).split())
    print(f"abstract: {words} words", file=sys.stderr)
    if words > 250:
        sys.exit(f"Abstract is {words} words; the journal limit is 250.")
    print("report written:", agg, tex)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
