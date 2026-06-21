#!/usr/bin/env python
"""
TA_splunk_security_advisories - real Splunk Security Advisories feed input.

Splunk publishes its security advisories at https://advisory.splunk.com.
There is NO structured (JSON/CSV/CSAF) export - only an RSS feed
(feed.xml) of advisory titles + links, with the structured detail
(severity, CVE ids, CVSS, affected/fixed versions per product) living in
each advisory's HTML page under a "Product Status" table.

This scripted input is that disclosure add-on for the vuln_sla_tracker
pipeline. Each run it:
  1. GETs the RSS feed and extracts every advisory (SVD id + URL).
  2. GETs each advisory page and parses severity, CVE list, CVSS score,
     and the per-product affected/fixed version rows.
  3. Normalises each "Affected Version" cell (e.g. "Below 5.7.4",
     "10.2.0 to 10.2.3") into the canonical range syntax the matcher's
     version_match.py understands ("<5.7.4", ">=10.2.0,<=10.2.3").
  4. Emits ONE structured JSON event per (advisory x affected product)
     to stdout. As a Splunk scripted input that lands in the configured
     index/sourcetype (splunk_security_advisories /
     splunk:security:advisories) - the exact schema vuln_matcher.py's
     FIELD_MAP reads.

This is REAL Splunk advisory data, not mock/sample data.

The tracking unit is the ADVISORY (SVD id), not the individual CVE: a
"Third-Party Package Updates" advisory bundles dozens of CVEs but is
remediated by a single upgrade to the fix version, so we track one finding
per (SVD, component) and carry the full CVE list in `cve_list`. The matcher
keys on the `cve_id` field, so we put the SVD id there (it is the
disclosure identifier); mock test fixtures put a CVE id there instead - the
matcher treats it as an opaque key either way.

Std-lib only (urllib/re/html/json/ssl) so nothing needs vendoring; Splunk
runs scripted inputs under its own python where ssl is available.

Env overrides (for testing):
  ADV_FEED_URL   - feed URL (default https://advisory.splunk.com/feed.xml)
  ADV_LIMIT      - cap number of advisories processed (default: all)
  ADV_TIMEOUT    - per-request timeout seconds (default 25)
"""

import os
import re
import ssl
import sys
import html
import json
import time
import urllib.request

FEED_URL = os.environ.get("ADV_FEED_URL", "https://advisory.splunk.com/feed.xml")
TIMEOUT = int(os.environ.get("ADV_TIMEOUT", "25"))
LIMIT = int(os.environ["ADV_LIMIT"]) if os.environ.get("ADV_LIMIT") else None
USER_AGENT = "TA-splunk-security-advisories/1.0 (+vuln_sla_tracker)"

# Splunk runs inside corporate networks behind a TLS-inspecting proxy; the
# advisory site is public and low-risk, so we don't pin certs. If you want
# strict verification, drop the unverified context.
_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE

SEV_WORDS = ("Critical", "High", "Medium", "Low", "Informational")
SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def log(msg):
    sys.stderr.write("[fetch_advisories] {}\n".format(msg))


def http_get(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, context=_CTX, timeout=TIMEOUT) as resp:
        return resp.read().decode("utf-8", "replace")


def strip_html(s):
    s = re.sub(r"<[^>]+>", " ", s or "")
    s = html.unescape(s).replace("\xa0", " ")
    return re.sub(r"\s+", " ", s).strip()


def parse_feed(xml):
    """-> list of (svd_id, advisory_url) from the RSS feed."""
    out = []
    for item in re.findall(r"<item>(.*?)</item>", xml, re.S):
        link_m = re.search(r"<link>\s*(.*?)\s*</link>", item, re.S)
        title_m = re.search(r"<title>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</title>",
                            item, re.S)
        if not link_m:
            continue
        url = re.sub(r"(?<!:)//", "/", link_m.group(1).strip())  # fix '//advisories'
        title = strip_html(title_m.group(1)) if title_m else ""
        svd_m = re.search(r"SVD-\d{4}-\d+", title) or re.search(r"SVD-\d{4}-\d+", url)
        svd = svd_m.group(0) if svd_m else (title.split(":")[0] if title else url)
        out.append((svd, url, title))
    return out


def _ver_token(s):
    """First version-like token in a string, or None."""
    m = re.search(r"\d+(?:\.\d+){0,3}", s or "")
    return m.group(0) if m else None


def normalise_range(affected, base, fix):
    """Human 'Affected Version' text -> canonical version_match range, or None.

    None means 'could not confidently parse' -> the matcher will surface it as
    a ParseError for human review rather than risk a wrong auto-confirm. Rows
    that are explicitly 'Not affected' return "" (skip - emit no event).
    """
    a = (affected or "").strip()
    low = a.lower()
    if low in ("", "not affected", "n/a", "na", "none", "-"):
        return ""  # sentinel: not affected, caller skips
    base_v = _ver_token(base)
    floor = (">=" + base_v + ",") if base_v else ""

    # "A to B" / "A - B" / "A through B" / en/em dashes -> >=A,<=B
    m = re.search(r"(\d+(?:\.\d+){0,3})\s*(?:to|through|-|–|—)\s*(\d+(?:\.\d+){0,3})", a, re.I)
    if m:
        return ">={},<={}".format(m.group(1), m.group(2))

    # "Below X" / "lower than X" / "prior to X" / "less than X" / "< X" -> >=base,<X
    m = re.search(r"(?:below|lower than|prior to|less than|earlier than|<)\s*(\d+(?:\.\d+){0,3})", a, re.I)
    if m:
        return "{}<{}".format(floor, m.group(1))

    # "X and higher" / "X or higher" / "X and above" / "X+" -> >=X
    m = re.search(r"(\d+(?:\.\d+){0,3})\s*(?:and|or)?\s*(?:higher|above|later|newer|\+)", a, re.I)
    if m:
        return ">=" + m.group(1)

    # "All versions" / "All" -> bounded by fix if known, else unparseable
    if low in ("all", "all versions"):
        fix_v = _ver_token(fix)
        return "{}<{}".format(floor, fix_v) if fix_v else None

    # Comma/semicolon separated list of exact versions -> OR of exacts
    if re.search(r"[;,]", a):
        parts = [p.strip() for p in re.split(r"[;,]", a) if _ver_token(p)]
        exacts = [_ver_token(p) for p in parts]
        if exacts:
            return "||".join(exacts)

    # Bare exact version
    if re.fullmatch(r"\d+(?:\.\d+){0,3}", a):
        return a

    return None  # unparseable -> matcher ParseError (safe, no auto-alert)


def best_severity(page_html, text):
    """Highest-ranked severity on the page.

    Single-CVE advisories carry one CVSS line ("Score: 9.1, Critical").
    "Third-Party Package Updates" advisories instead list a Severity per
    bundled package (Package | CVE | Severity), so the advisory's headline
    severity is the WORST of those - take the max rank, not the first hit.
    """
    candidates = []
    candidates += re.findall(r'label="Severity"[^>]*>\s*([A-Za-z]+)', page_html)
    m = re.search(r"Score:\s*[0-9.]+\s*,\s*([A-Za-z]+)", text)
    if m:
        candidates.append(m.group(1))
    candidates += re.findall(r"Severity\b[^A-Za-z]{0,10}("
                             + "|".join(SEV_WORDS) + r")", text, re.I)
    best, best_rank = None, -1
    for c in candidates:
        rank = SEV_RANK.get(c.strip().lower())
        if rank is not None and rank > best_rank:
            best, best_rank = c.strip().capitalize(), rank
    return best


def parse_advisory(page_html, svd, url):
    """-> dict with severity, cvss, cve list, and per-product version rows."""
    text = strip_html(page_html)

    cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", page_html)))

    cvss = None
    m = re.search(r"Score:\s*([0-9]{1,2}(?:\.[0-9])?)", text)
    if m:
        cvss = m.group(1)
    sev = best_severity(page_html, text)

    rows = []
    for table in re.findall(r"<table[^>]*>(.*?)</table>", page_html, re.S | re.I):
        trs = re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S | re.I)
        if not trs:
            continue
        header = [strip_html(c).lower()
                  for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", trs[0], re.S | re.I)]
        if "product" not in header or not any("affected" in h for h in header):
            continue
        idx = {h: i for i, h in enumerate(header)}

        def col(cells, key):
            for h, i in idx.items():
                if key in h and i < len(cells):
                    return cells[i]
            return ""

        for tr in trs[1:]:
            cells = [strip_html(c)
                     for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, re.S | re.I)]
            if not any(cells):
                continue
            rows.append({
                "product": col(cells, "product"),
                "base": col(cells, "base"),
                "affected": col(cells, "affected"),
                "fix": col(cells, "fix"),
            })

    return {"severity": sev, "cvss": cvss, "cves": cves, "rows": rows}


def build_events(svd, url, title, info):
    """One JSON event per (advisory x affected product row)."""
    events = []
    cve_list = ",".join(info["cves"])
    for row in info["rows"]:
        if not row["product"]:
            continue
        vrange = normalise_range(row["affected"], row["base"], row["fix"])
        if vrange == "":
            continue  # 'Not affected' row
        events.append({
            # Field names below ARE vuln_matcher.py's FIELD_MAP - keep in sync.
            "cve_id": svd,                       # disclosure identifier (SVD)
            "advisory_id": svd,
            "cve_list": cve_list,                # the real CVEs this SVD covers
            "affected_product": row["product"],
            "base_version": row["base"],
            "affected_versions": vrange if vrange is not None else row["affected"],
            "affected_versions_raw": row["affected"],
            "version_parse_ok": vrange is not None,
            "severity": info["severity"] or "Unknown",
            "cvss_score": info["cvss"] or "",
            "fixed_version": row["fix"],
            "reference_url": url,
            "title": title,
        })
    return events


def main():
    log("fetching feed: {}".format(FEED_URL))
    advisories = parse_feed(http_get(FEED_URL))
    log("feed advisories: {}".format(len(advisories)))
    if LIMIT:
        advisories = advisories[:LIMIT]

    total = 0
    for svd, url, title in advisories:
        try:
            info = parse_advisory(http_get(url), svd, url)
        except Exception as e:           # one bad page must not kill the run
            log("ERROR parsing {} ({}): {}".format(svd, url, e))
            continue
        for ev in build_events(svd, url, title, info):
            print(json.dumps(ev))
            total += 1
        time.sleep(0.15)                 # be polite to the advisory site
    log("emitted {} advisory/product events".format(total))


if __name__ == "__main__":
    main()
