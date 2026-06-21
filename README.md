# Splunk Vulnerability SLA Tracker

Two Splunk apps that together automate Splunk security advisory tracking — from ingestion to SLA-enforced alerting.

| App | Role |
|---|---|
| `TA_splunk_security_advisories` | Pulls live advisories from `advisory.splunk.com` into a Splunk index |
| `vuln_sla_tracker` | Confirms which advisories affect your installed components and tracks SLA deadlines |

**Core principle: nothing is surfaced unless it is confirmed.** A CVE only becomes a finding if (a) the affected component is actually installed, and (b) the installed version falls inside the advisory's affected range. Advisories for versions you are not running never reach the index, dashboard, or an alert.

---

## How it works

```
advisory.splunk.com
     |
     v (daily)
TA_splunk_security_advisories
     bin/fetch_advisories.py
     |
     +--> index=splunk_security_advisories
          sourcetype=splunk:security:advisories
          (one event per advisory x affected product)
     |
     v (every 3h for Critical, daily for High/Medium)
vuln_sla_tracker
     bin/vuln_matcher.py
     |
     +--> REST: installed apps + versions
     +--> search splunk_security_advisories for matching severities
     +--> version range check (version_match.py)
     +--> KV Store: vuln_sla_tracking
     |
     +--> stdout --> index=vuln_findings  (ONLY on state change)
                      sourcetype=vuln_sla_finding
                      transition = New | Breach | Resolved | Excluded | ParseError
     |
     v
Saved searches (default/savedsearches.conf)
     [Vuln SLA - Critical Alert]   -> instant email, suppressed per finding for 30d
     [Vuln SLA - Critical Breach]  -> repeats every run until resolved
     [Vuln SLA - High Medium Digest] -> daily digest email
     [Vuln SLA - ParseError Digest]  -> daily digest for advisory parse failures
```

The matcher emits events **only on state transitions** — not on every run. This is what prevents alert fatigue: a Critical advisory that is confirmed but not yet patched sends one email on discovery and one escalation email per run once the 7-day SLA has breached.

---

## SLA policy

| Severity | SLA | Alert behaviour |
|---|---|---|
| Critical | 7 days | Instant email on New; repeat escalation each run on Breach |
| High | 30 days | Daily digest email |
| Medium | 90 days | Daily digest email |

SLA values are in `vuln_sla_tracker/lookups/sla_thresholds.csv` and can be adjusted without touching code.

---

## Exclusions

`vuln_sla_tracker/lookups/exclusions.csv` lets you suppress alerts for specific components or CVEs:

| Column | Use |
|---|---|
| `component` | Exact app name, glob (`org_internal_*`), or `*` for any |
| `cve_id` | Exact advisory/CVE id or `*` for any |
| `expiry_date` | Optional ISO date — exclusion lapses automatically after this date |

Excluded findings still get a KV Store record (`status=Excluded`) and appear in the dashboard audit panel. The design intent is "suppress the alert, keep the trail".

---

## Dashboard

The `vuln_sla_overview` dashboard (included in `vuln_sla_tracker`) shows:

- Open Critical / High / Medium counts with colour thresholds
- Currently breached findings
- Full open findings table: CVE id, component, installed version, fix version, recommended upgrade, days remaining
- Excluded findings audit trail
- Findings that could not be confirmed (unknown version / unparseable advisory range)
- New findings trend by severity over 30 days

---

## Install

### Prerequisites

Both apps share the `version_match.py` library (bundled in `vuln_sla_tracker/bin/lib/`). All dependencies are vendored — no `pip install` needed.

### 1 — Deploy the advisory feed (TA)

> Deploy on a Heavy Forwarder or on-prem search head. `advisory.splunk.com` requires outbound HTTP; Splunk Cloud restricts customer scripted-input egress.

```bash
cp -r TA_splunk_security_advisories $SPLUNK_HOME/etc/apps/
```

Create the index:
```ini
# indexes.conf on your indexer(s)
[splunk_security_advisories]
homePath   = $SPLUNK_DB/splunk_security_advisories/db
coldPath   = $SPLUNK_DB/splunk_security_advisories/colddb
thawedPath = $SPLUNK_DB/splunk_security_advisories/thaweddb
```

Restart Splunk. The scripted input runs daily; confirm data with:
```spl
index=splunk_security_advisories | stats count by affected_product severity
```

### 2 — Deploy the tracker app

```bash
cp -r vuln_sla_tracker $SPLUNK_HOME/etc/apps/
```

Create the findings index:
```ini
[vuln_findings]
homePath   = $SPLUNK_DB/vuln_findings/db
coldPath   = $SPLUNK_DB/vuln_findings/colddb
thawedPath = $SPLUNK_DB/vuln_findings/thaweddb
```

Configure email recipients in `local/savedsearches.conf`:
```ini
[Vuln SLA - Critical Alert]
action.email.to = security-team@your-org.com

[Vuln SLA - Critical Breach]
action.email.to = security-team@your-org.com

[Vuln SLA - High Medium Digest]
action.email.to = security-team@your-org.com

[Vuln SLA - ParseError Digest]
action.email.to = security-team@your-org.com
```

Configure Splunk's outbound email: *Settings > Server settings > Email settings*.

Restart Splunk. The KV Store collection (`vuln_sla_tracking`) is created on restart.

### 3 — Verify

After the first matcher run:
```spl
| inputlookup vuln_sla_tracking_lookup | head 20
```
```spl
index=vuln_findings sourcetype=vuln_sla_finding | head 20
```

---

## Configuration

### Disclosure index name

If you use a different index name for the advisory feed, update `VULN_DISCLOSURE_INDEX` at the top of `vuln_sla_tracker/bin/vuln_matcher.py` and the `index =` stanza in `TA_splunk_security_advisories/default/inputs.conf`.

### Field mapping

`FIELD_MAP` in `vuln_matcher.py` maps the advisory feed's field names to what the matcher expects. If you replace `TA_splunk_security_advisories` with your own feed, update this dict to match your schema.

### Product matching

`product_matches()` in `vuln_matcher.py` does a normalised substring match between the installed app name and the advisory's product field, with a small alias table for the core platform. Tighten this for your environment once you have seen real advisory data.

---

## License

MIT
