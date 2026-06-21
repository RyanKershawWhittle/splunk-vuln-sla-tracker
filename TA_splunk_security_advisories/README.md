# TA_splunk_security_advisories

The **disclosure feed** for `vuln_sla_tracker`. Pulls **real** Splunk
security advisories from <https://advisory.splunk.com> and writes them, as
structured events, into the `splunk_security_advisories` index. No mock /
sample data.

## Why this exists

Splunk does not publish a structured (JSON/CSV/CSAF) advisory export - only an
RSS feed (`feed.xml`) of advisory titles + links. The actual detail
(severity, CVE list, CVSS, affected/fixed versions per product) lives in each
advisory's HTML page, in a *Product Status* table. This add-on is the small
amount of glue that turns that into clean, queryable events the matcher can
range-check against installed components.

## What it does each run (`bin/fetch_advisories.py`, scripted input, daily)

1. GET `feed.xml`; extract every advisory (SVD id + URL).
2. GET each advisory page; parse:
   - **severity** - the headline severity (for "Third-Party Package Updates"
     advisories that list a severity per bundled package, the **worst** one);
   - **CVE list** - every `CVE-####-####` on the page;
   - **CVSS score**;
   - the **Product Status** rows: product, base version, affected version,
     fix version.
3. **Normalise** each human "Affected Version" string into the canonical range
   syntax `version_match.py` expects:
   | Advisory text | Emitted range |
   |---|---|
   | `Below 5.7.4` (base `5.7`) | `>=5.7,<5.7.4` |
   | `10.2.0 to 10.2.3` | `>=10.2.0,<=10.2.3` |
   | `9.0.0 and higher` | `>=9.0.0` |
   | `Not affected` | *(row skipped)* |
   | *unrecognised* | raw text passed through -> matcher flags `ParseError` for review (never a false auto-confirm) |
4. Emit **one JSON event per (advisory x affected product)** to stdout ->
   indexed into `splunk_security_advisories` /
   `splunk:security:advisories`.

## Event schema (this IS `vuln_matcher.py`'s `FIELD_MAP`)

| Field | Meaning |
|---|---|
| `cve_id` | the disclosure identifier - the **SVD id** (e.g. `SVD-2026-0610`). The tracking unit is the advisory, because one upgrade to the fix version remediates the whole advisory. |
| `cve_list` | the real CVEs the SVD bundles (comma-separated) |
| `advisory_id` | same SVD id (explicit) |
| `affected_product` | e.g. `Splunk Enterprise` |
| `affected_versions` | normalised range (`>=10.2.0,<=10.2.3`) |
| `affected_versions_raw` | the original advisory text |
| `version_parse_ok` | `true` if the range parsed cleanly |
| `severity` | `Critical`/`High`/`Medium`/`Low` |
| `cvss_score`, `fixed_version`, `base_version`, `reference_url`, `title` | as on the advisory |

## Install / config

1. Create the `splunk_security_advisories` index (ACS on Cloud;
   `data/indexes` REST on-prem). This add-on ships **no** `indexes.conf`.
2. Deploy the add-on; the scripted input is enabled by default (daily).
3. Confirm data: `index=splunk_security_advisories | stats count by affected_product severity`.

## Notes / limits

- **Outbound HTTP.** The input fetches `advisory.splunk.com`. On Splunk Cloud,
  customer scripted inputs that egress are restricted - run this add-on on an
  on-prem/heavy-forwarder tier and forward to Cloud, or have Splunk vet it.
  AppInspect will flag the scripted input for manual cloud review.
- **HTML scraping is inherently brittle.** If Splunk restructures the advisory
  page, the Product Status parser may need updating; `version_parse_ok=false`
  and `ParseError` transitions are the early-warning signals. Std-lib only
  (`urllib`/`re`/`html`), so nothing to vendor.
- Re-emits a full snapshot each run; the matcher de-dupes by `(cve_id,
  component)` in its KV Store, so duplicates don't create duplicate findings.
