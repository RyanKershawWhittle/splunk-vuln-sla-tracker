# Vulnerability SLA Tracker

Confirms which CVEs from your vulnerability disclosure add-on actually
affect installed Splunk apps/add-ons or the core platform version, tracks
each confirmed finding's SLA, and alerts on state changes only.

**Core principle: nothing is surfaced unless it's confirmed.** A CVE only
becomes a "finding" if (a) the component is actually installed, and (b) the
installed version falls inside the CVE's affected range. CVEs for versions
you're not running never reach the index, dashboard, or an alert.

## How it works

1. `bin/vuln_matcher.py` runs as a scripted input (see `inputs.conf`):
   Critical every 3h, High/Medium daily.
2. Each run: pulls installed components via REST, pulls relevant CVEs from
   your disclosure index, confirms version-in-range matches, and tracks
   confirmed findings in a KV Store collection (`vuln_sla_tracking`).
3. It only ever emits an event on a state change - `New`, `Breach`, or
   `Resolved` - never on every run. That's what keeps alerts to the point.
4. Saved searches (`savedsearches.conf`) email on those events: an instant
   alert for Critical, a once-daily digest email for High/Medium (the
   digest is just Splunk's normal alert email containing that run's full
   results table - no extra code needed).
5. `vuln_sla_overview` dashboard shows open findings, days remaining /
   overdue, and a trend by severity.

## Recommended fix

Every confirmed finding gets a `recommended_fix` field, computed at detection
time: `"Upgrade {component} to {fixed_version}"` if the disclosure feed
provides a fixed version, otherwise a fallback pointing at the advisory URL.
It's included in both alert emails and the dashboard's open findings table.

## Excluding components or CVEs from alerting

`lookups/exclusions.csv` controls this - three columns matter:

| Column | Use |
|---|---|
| `component` | exact app/add-on name, or `*` for any |
| `cve_id` | exact CVE ID, or `*` for any |
| `expiry_date` | optional ISO date (`YYYY-MM-DD`) - exclusion lapses automatically after this date, so risk acceptances don't silently persist forever |

Examples:
- `ThirdPartyApp,*,...` - exclude that whole app from alerting (e.g. a
  vendor app outside your patch scope)
- `*,CVE-2026-12345,...` - exclude one specific CVE everywhere
- `MyCustomApp,CVE-2026-12345,...` - exclude just that one pairing

Excluded findings still get a KV Store record (status=`Excluded`) and show
up in the dashboard's audit panel - the design intent is "suppress the
alert, keep the trail," not "make it disappear." If you'd rather skip the
matching entirely for performance/privacy reasons instead, that's a small
change to `product_matches()` in `vuln_matcher.py` - flag if you want that.

## Disclosure feed: the real add-on (round 2)

> **The real disclosure add-on now exists: `TA_splunk_security_advisories`.**
> It ingests REAL Splunk advisories from `advisory.splunk.com` (severity, CVE
> list, CVSS, per-product affected/fixed versions) into
> `splunk_security_advisories` / `splunk:security:advisories` - the exact
> schema below, which is what `FIELD_MAP` reads. See that add-on's README and
> `../VALIDATION-round2.md`. `cve_id` holds the advisory's SVD id for real
> data. The mock seeders below remain only for deliberately-constructed test
> fixtures (apps the real feed can't cover) - they write the same schema.

The schema (real add-on + mock seeders both emit this):

The seeder writes events that match `FIELD_MAP` 1:1:

| Splunk object | Test value |
|---|---|
| index | `splunk_security_advisories` |
| sourcetype | `splunk:security:advisories` |
| event fields | `cve_id`, `affected_product`, `affected_versions`, `severity`, `cvss_score`, `fixed_version`, `reference_url` |

`affected_versions` uses the range syntax `version_match.py` expects
(`>=1.0.0,<1.1.0`, `||` for disjoint ranges, bare string = exact). `severity`
is `Critical`/`High`/`Medium`. Findings are written to index `vuln_findings`
(sourcetype `vuln_sla_finding`).

## Before you deploy - placeholders (resolved for the docker test)

These shipped as `PLACEHOLDER_*` and are now set to the docker-test values
above. Repoint them for the real environment:

| File | What to change |
|---|---|
| `default/inputs.conf` | `index` = `vuln_findings` (was `PLACEHOLDER_vuln_findings_idx`) |
| `default/savedsearches.conf` | same index, plus `action.email.to` (test: `security-team@vuln-test.local`) |
| `default/alert_actions.conf` | SMTP host (test: `mailpit:1025`) - delete this file in production if LBG's mailserver is configured globally |
| `bin/vuln_matcher.py` | `VULN_DISCLOSURE_INDEX`=`splunk_security_advisories`, `VULN_DISCLOSURE_SOURCETYPE`=`splunk:security:advisories`, and **`FIELD_MAP`** |

**`FIELD_MAP` is the one that actually matters most** - I don't have your
disclosure add-on's real schema, so the field names in there are
placeholders. Run this first and update the dict to match:

```spl
| search index=splunk_security_advisories | head 1 | table *
```

Specifically confirm: the field holding the affected product/component
name, the field holding the version range (and what format it's in -
the matcher expects something like `>=9.1,<9.1.5`; if your feed uses CPE
strings or a different range syntax, `version_match.py` will need
adjusting), and the severity field's exact values (`Critical`/`High`/
`Medium` vs `CRITICAL`/etc - the script normalizes with `.capitalize()`,
so `CRITICAL` becomes `Critical` automatically, but double check).

Also sanity-check `product_matches()` in `vuln_matcher.py` - it currently
does a simple substring match between the installed app name and the
disclosure feed's product field, plus a small alias list for the core
platform (`CORE_PRODUCT_ALIASES`). This is a reasonable starting point but
worth tightening once you see real data - e.g. if your feed uses CPE
strings instead of plain names, you'll want a proper CPE match instead.

## Install (docker test env)

1. Copy `vuln_sla_tracker/` into `$SPLUNK_HOME/etc/apps/`.
2. Create the `splunk_security_advisories` and `vuln_findings` indexes (via REST
   `data/indexes`, `indexes.conf`, or the UI).
3. **Dependencies are vendored** into `bin/lib/` (`splunklib`, `packaging`,
   `deprecation`) so imports resolve with no pip step. The script does
   `sys.path.insert(0, bin/lib)`, so they load under Splunk's bundled Python.
   `pip install -r requirements.txt` is only needed if you re-vendor. NB: on
   this build, `$SPLUNK_HOME/bin/python3` has **no working `ssl` module**
   outside `splunk cmd`, and a global pip install hit a permissions wall - so
   pip-into-Splunk's-python is unreliable; vendoring is the robust path.
4. Restart Splunk (creates the KV Store collection from `collections.conf`),
   or enable the inputs from Settings > Data Inputs > Scripts.
5. To test the matcher manually without waiting for the schedule, pipe in a
   real session key (replicating `passAuth`) - see `scripts/run_matcher.sh`,
   which mints a key, runs the matcher as the `splunk` user, and indexes the
   emitted events into `vuln_findings` exactly as the scripted input would:
   ```
   echo "<session_key>" | splunk cmd python3 bin/vuln_matcher.py --severity critical
   ```
   Check the KV store (`| inputlookup vuln_sla_tracking_lookup`) and the
   findings index to confirm records/transitions.
6. Trigger the saved searches to confirm email. NOTE: in testing, a manual
   REST `.../dispatch?trigger_actions=1` did **not** fire the email action;
   the **scheduler** does (set `cron_schedule` + `is_scheduled=1` via REST -
   the conf key `enableSched` is rejected by the saved/searches handler).

## Docker E2E test fixes (2026-06-20)

Found and fixed while validating against Splunk 10.2.3 in docker:

- **`get_disclosed_cves` returned nothing** - it paired `output_mode="json"`
  with `results.ResultsReader` (an XML parser). Switched to
  `results.JSONResultsReader` + `count=0`. This was a silent show-stopper:
  zero CVEs ever matched.
- **KV namespace** - `connect()` now binds `owner=nobody, app=vuln_sla_tracker`
  so `service.kvstore["vuln_sla_tracking"]` resolves deterministically.
- **Busy-wait** - `while not job.is_done(): pass` -> `time.sleep(0.2)`.
- **Alerts never fired (silent)** - both saved-search `search` strings started
  with the explicit `search` keyword (`search index=...`). On 10.2.3 that made
  the alert's eventSearch decomposition append a stray literal `search` term,
  so the search matched 0 events (`result_count=0`, `alert_actions=""`) and no
  email ever sent. Fixed by starting the searches with `index=...`. This was
  the single hardest bug to spot - the search returned results when run by hand
  but 0 when dispatched as an alert.
- **Alert owner / dispatch user** - app-shipped saved searches are owned by
  `nobody`, which has no index-search role; reassign the alerts to a service
  account with index access (test used `admin`) or they return 0 results.
- **Dashboard** - the three "Open (SLA)" single-value panels counted
  `status!=Resolved` only, so an Excluded finding inflated them; added
  `status!=Excluded` to match the open-findings table.
- Placeholders resolved (indexes, recipient, SMTP) as tabled above.

## What's intentionally left for you to extend later

- No ServiceNow integration yet - findings just alert via email for now.
  Given you already have a ServiceNow pipeline pattern from other work,
  this would slot in the same way: another saved search or a small addition
  to `emit_event()`.
- No ParseError alerting - unparseable version ranges are written as
  `transition=ParseError` events so they're visible in the findings index,
  but nothing currently alerts on them. Worth a periodic sweep search once
  you see how often it happens with real data.
- Resolution detection relies on a CVE+component pair simply not appearing
  in a later confirmed-match run (i.e. you patched it). If the disclosure
  feed itself stops reporting a CVE for unrelated reasons, this would
  incorrectly mark it resolved - low risk, but worth knowing.
