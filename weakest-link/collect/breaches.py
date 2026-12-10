"""Breach outcome sources.

hhs       HHS OCR breach portal: CSV export of the 'under investigation' and 'archive' tabs.
ca        California AG data breach list: CSV export plus the detail-page link and notice PDF for
          each entry; PDF text is extracted for data-type coding.

Outputs   data/breaches/hhs_ocr.csv, ca_ag.csv, ca_notices/<id>.pdf, ca_notices_text.csv

Usage     python3 -m collect.breaches hhs | ca [--since YYYY-MM-DD]
"""
import argparse
import re
import sys
import time

import pandas as pd

from common import DATA, session

OUT = DATA / "breaches"
(OUT / "ca_notices").mkdir(parents=True, exist_ok=True)
OCR = "https://ocrportal.hhs.gov/ocr/breach/"
VS = re.compile(r'name="javax.faces.ViewState"[^>]*value="([^"]+)"')


def _csv_control(html):
    m = re.search(r"\{'(ocrForm:[^']+)':'[^']+'\}[^>]*>\s*<img[^>]*alt=\"CSV\"", html)
    return m.group(1) if m else None


def _tabview(html):
    m = re.search(r'PrimeFaces\.cw\("TabView","[^"]+",\{id:"([^"]+)"', html)
    return m.group(1)


def _read_ocr_csv(text, tab):
    from io import StringIO
    df = pd.read_csv(StringIO(text), dtype=str)
    df.columns = ["entity", "state", "entity_type", "individuals", "submission_date", "breach_type",
                  "location", "business_associate_present", "web_description"][:len(df.columns)]
    df["tab"] = tab
    return df


def hhs():
    s = session()
    r = s.get(OCR + "breach_frontpage.jsf", timeout=60)
    vs = VS.search(r.text).group(1)
    link = re.search(r"\{'(ocrForm:[^']+)':'[^']+'\}[^>]*>\s*View HIPAA Breach Reports", r.text)
    nav = link.group(1) if link else "ocrForm:j_idt39"
    r = s.post(OCR + "breach_frontpage.jsf", files={"ocrForm": (None, "ocrForm"), "javax.faces.ViewState": (None, vs), nav: (None, nav)}, timeout=120)
    page = r.url
    frames = []
    vs = VS.search(r.text).group(1)
    cid = _csv_control(r.text)
    e = s.post(page, files={"ocrForm": (None, "ocrForm"), "javax.faces.ViewState": (None, vs), cid: (None, cid)}, timeout=300)
    frames.append(_read_ocr_csv(e.text, "under_investigation"))
    tv = _tabview(r.text)
    ajax = {"javax.faces.partial.ajax": "true", "javax.faces.source": tv, "javax.faces.partial.execute": tv,
            "javax.faces.partial.render": "ocrForm:breachReports ocrForm:results", "javax.faces.behavior.event": "tabChange",
            "javax.faces.partial.event": "tabChange", tv + "_contentLoad": "true", tv + "_newTab": tv + ":archiveTab",
            tv + "_tabindex": "1", tv + "_activeIndex": "1", "ocrForm": "ocrForm", "javax.faces.ViewState": vs}
    a = s.post(page, files={k: (None, v) for k, v in ajax.items()},
               headers={"Faces-Request": "partial/ajax", "X-Requested-With": "XMLHttpRequest"}, timeout=120)
    m = re.search(r"ViewState[^>]*><!\[CDATA\[([^\]]+)", a.text)
    vs2 = m.group(1) if m else vs
    cid2 = _csv_control(a.text) or cid
    e2 = s.post(page, files={"ocrForm": (None, "ocrForm"), "javax.faces.ViewState": (None, vs2),
                             tv + "_activeIndex": (None, "1"), cid2: (None, cid2)}, timeout=600)
    frames.append(_read_ocr_csv(e2.text, "archive"))
    df = pd.concat(frames).drop_duplicates(["entity", "state", "submission_date", "individuals"])
    df["submission_date"] = pd.to_datetime(df["submission_date"], format="%m/%d/%Y", errors="coerce")
    df.to_csv(OUT / "hhs_ocr.csv", index=False)
    print(f"HHS OCR: {len(df)} breach reports", file=sys.stderr)


def ca(since):
    s = session()
    base = "https://oag.ca.gov/privacy/databreach/list"
    lst = pd.read_csv(base + "-export", dtype=str)
    lst.columns = ["entity", "breach_dates", "reported_date"]
    links, page = [], 0
    while True:
        h = s.get(base, params={"page": page}, timeout=60).text
        rows = re.findall(r'<a href="(https://oag\.ca\.gov/ecrime/databreach/reports/(sb24-\d+))">([^<]+)</a>.*?views-field-created[^>]*>\s*([\d/]+)', h, re.S)
        if not rows:
            break
        links += [{"url": u, "notice_id": i, "entity": n.strip(), "reported_date": d} for u, i, n, d in rows]
        page += 1
        time.sleep(1)
    lk = pd.DataFrame(links)
    lk["reported_date_dt"] = pd.to_datetime(lk["reported_date"], format="%m/%d/%Y", errors="coerce")
    lk = lk[lk["reported_date_dt"] >= pd.Timestamp(since)]
    texts = []
    from pypdf import PdfReader
    for r in lk.itertuples():
        pdf_path = OUT / "ca_notices" / f"{r.notice_id}.pdf"
        if not pdf_path.exists():
            d = s.get(r.url, timeout=60).text
            pdfs = re.findall(r'href="(https://oag\.ca\.gov/system/files/[^"]+\.pdf)"', d)
            if pdfs:
                pdf_path.write_bytes(s.get(pdfs[0], timeout=120).content)
            time.sleep(1)
        txt = ""
        if pdf_path.exists():
            try:
                txt = " ".join(p.extract_text() or "" for p in PdfReader(pdf_path).pages)
            except Exception:
                txt = ""
        texts.append({"notice_id": r.notice_id, "text": re.sub(r"\s+", " ", txt)[:100000]})
    lk.drop(columns="reported_date_dt").to_csv(OUT / "ca_ag.csv", index=False)
    pd.DataFrame(texts).to_csv(OUT / "ca_notices_text.csv", index=False)
    print(f"CA AG: {len(lk)} notices since {since}", file=sys.stderr)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("source", choices=["hhs", "ca"])
    ap.add_argument("--since", default="2015-01-01")
    a = ap.parse_args()
    hhs() if a.source == "hhs" else ca(a.since)
