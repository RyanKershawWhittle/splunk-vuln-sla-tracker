#!/usr/bin/env python
"""
Vulnerability SLA Tracker - matcher / state engine.

What it does, each run:
  1. Pulls installed Splunk apps/add-ons + their versions, and the core
     Splunk platform version, via the REST API.
  2. Pulls CVE records for the requested severities from your vulnerability
     disclosure add-on's index.
  3. For each CVE, checks whether any installed component's version is
     actually inside the affected range (not just "this CVE mentions
     Splunk somewhere"). Only confirmed matches proceed.
  4. Tracks each confirmed (cve_id, component) finding in a KV Store with
     a first_detected timestamp and an SLA deadline based on severity.
  5. Emits an event ONLY on a state transition: New, Breach, or Resolved.
     This is what stops alert fatigue - a saved search on top of these
     events only fires when something actually changed.

Run as a Splunk scripted input (see inputs.conf). Splunk passes a session
key on stdin when `passAuth` is set, so no credentials are stored in the app.

This is a first working draft - test thoroughly in your docker env before
running against anything real. See README.md for what to verify, especially
the FIELD_MAP and product-matching logic, which depend on your disclosure
add-on's actual schema.
"""

import sys
import os
import csv
import json
import re
import time
import fnmatch
import argparse
import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from version_match import is_version_affected  # noqa: E402

import splunklib.client as client  # noqa: E402
import splunklib.results as results  # noqa: E402

# ---------------------------------------------------------------------------
# PLACEHOLDERS - update for your environment. See README.md.
# ---------------------------------------------------------------------------

SPLUNKD_HOST = "127.0.0.1"
SPLUNKD_PORT = 8089

# Disclosure feed location. Written by the TA_splunk_security_advisories
# add-on, which ingests the REAL Splunk advisories from advisory.splunk.com
# (severity, CVE list, CVSS, per-product affected/fixed versions). The mock
# seeder (scripts/seed_cve_disclosure.py) writes the SAME schema to the SAME
# index for deliberately-constructed test fixtures (apps the real feed can't
# cover, e.g. acme_*/test_*/zz_* in the wildcard + enumeration tests).
VULN_DISCLOSURE_INDEX = "splunk_security_advisories"
VULN_DISCLOSURE_SOURCETYPE = "splunk:security:advisories"

# Field names in the disclosure feed - the contract the add-on emits and the
# seeder mirrors. NB: `cve_id` holds the *disclosure identifier*: for real
# Splunk advisories that is the SVD id (e.g. SVD-2026-0610, with the bundled
# CVEs in `cve_list`); for mock fixtures it is a CVE id. The matcher treats it
# as an opaque per-finding key either way. Verify against live data with:
#   | search index=splunk_security_advisories | head 1 | table *
FIELD_MAP = {
    "cve_id": "cve_id",
    "product": "affected_product",
    "version_range": "affected_versions",
    "severity": "severity",
    "cvss_score": "cvss_score",
    "fixed_version": "fixed_version",
    "advisory_url": "reference_url",
}

# Product name strings used by the disclosure feed for the core platform
# itself (as opposed to an individual app/add-on). Add any variants you see.
CORE_PRODUCT_ALIASES = ["splunk enterprise", "splunk cloud platform", "splunk core"]

KVSTORE_COLLECTION = "vuln_sla_tracking"
SLA_LOOKUP_FILE = "sla_thresholds.csv"

# ---------------------------------------------------------------------------


def get_session_key():
    """Splunk passes a session key on stdin when passAuth is set in inputs.conf."""
    if not sys.stdin.isatty():
        line = sys.stdin.readline().strip()
        if line:
            return line
    return None


def connect():
    # Bind to this app's namespace so the KV Store collection
    # (vuln_sla_tracking) resolves regardless of how it's exported.
    ns = {"owner": "nobody", "app": "vuln_sla_tracker"}
    session_key = get_session_key()
    if session_key:
        return client.connect(
            host=SPLUNKD_HOST, port=SPLUNKD_PORT, token=session_key, **ns
        )
    # Manual/docker testing fallback - set env vars rather than hardcoding.
    return client.connect(
        host=SPLUNKD_HOST,
        port=SPLUNKD_PORT,
        username=os.environ.get("SPLUNK_USER", "admin"),
        password=os.environ.get("SPLUNK_PASSWORD", "changeme"),
        **ns,
    )


def get_installed_components(service):
    """Core platform version + EVERY installed app/add-on and its version.

    Enumeration MUST be exhaustive: on a real estate with hundreds of apps a
    missed add-on is a silently un-scanned attack surface. We page explicitly
    with ``iter(pagesize=...)`` rather than relying on a bare ``for app in
    service.apps``.

    DO NOT "fix" this to ``service.apps.list(count=0)``. In splunklib 2.x
    ``count=0`` is read as "return zero items", so that call yields an EMPTY
    list and the matcher would scan nothing (verified against 10.2.3 with
    splunklib 2.1.1: bare iteration returned all apps, ``list(count=0)``
    returned 0). ``iter(pagesize=N)`` is the version-safe way to walk the
    whole collection - it keeps fetching fixed-size pages until a short page
    comes back, regardless of the ``null_count`` default.

    Apps with no ``version`` key are recorded as ``"unknown"`` so the matcher
    can flag them distinctly (transition=VersionUnknown) rather than silently
    dropping them or mislabelling them as a feed ParseError.
    """
    core_version = service.info.get("version") or "unknown"
    components = [{"component": "splunk_core", "version": core_version}]
    for app in service.apps.iter(pagesize=100):
        version = (app.content.get("version") or "").strip() or "unknown"
        components.append({"component": app.name, "version": version})
    return components


def get_disclosed_cves(service, severities):
    sev_clause = " OR ".join(
        '{}="{}"'.format(FIELD_MAP["severity"], s) for s in severities
    )
    spl = (
        "search index={idx} sourcetype={st} ({sev}) "
        "| table {cve},{prod},{rng},{sevf},{cvss},{fixed},{url}"
    ).format(
        idx=VULN_DISCLOSURE_INDEX,
        st=VULN_DISCLOSURE_SOURCETYPE,
        sev=sev_clause,
        cve=FIELD_MAP["cve_id"],
        prod=FIELD_MAP["product"],
        rng=FIELD_MAP["version_range"],
        sevf=FIELD_MAP["severity"],
        cvss=FIELD_MAP["cvss_score"],
        fixed=FIELD_MAP["fixed_version"],
        url=FIELD_MAP["advisory_url"],
    )
    job = service.jobs.create(spl, earliest_time="-7d", latest_time="now")
    while not job.is_done():
        time.sleep(0.2)
    rows = []
    # output_mode="json" must be paired with JSONResultsReader; the plain
    # ResultsReader is an XML parser and silently yields nothing on JSON.
    # count=0 disables the default 100-row cap.
    reader = results.JSONResultsReader(job.results(count=0, output_mode="json"))
    for row in reader:
        if isinstance(row, dict):
            rows.append(row)
    job.cancel()
    return rows


def load_sla_days():
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "lookups", SLA_LOOKUP_FILE
    )
    sla = {}
    with open(path) as f:
        for row in csv.DictReader(f):
            sla[row["severity"]] = int(row["sla_days"])
    return sla


def load_exclusions():
    """
    Reads lookups/exclusions.csv. Each row excludes a component (or "*" for
    any), a CVE (or "*" for any), or a specific component+CVE pair from
    alerting. Rows with a past expiry_date are ignored - exclusion lapses
    automatically rather than silently persisting forever.
    """
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "lookups", "exclusions.csv"
    )
    if not os.path.exists(path):
        return []
    today = datetime.date.today().isoformat()
    rows = []
    with open(path) as f:
        for row in csv.DictReader(f):
            expiry = (row.get("expiry_date") or "").strip()
            if expiry and expiry < today:
                continue
            rows.append(row)
    return rows


def _exclusion_matches(pattern, value):
    """Match one exclusion-rule field against one component/CVE value.

    - empty or ``*``  -> matches anything
    - otherwise        -> exact match OR a shell-style glob

    The glob is what lets ``org_*`` exclude every ``org_payments_app`` /
    ``org_*`` add-on (owned internally, patched via your own pipeline), and
    ``*-addon`` match a naming convention - while a plain name like
    ``acme_db_connect`` still only matches itself. Case-sensitive on purpose:
    Splunk app ids are case-sensitive, so ``ORG_*`` must not match ``org_x``.
    """
    pattern = (pattern or "").strip()
    if pattern in ("", "*"):
        return True
    value = value or ""
    return pattern == value or fnmatch.fnmatchcase(value, pattern)


def excluded_reason(component, cve_id, exclusions):
    for ex in exclusions:
        if _exclusion_matches(ex.get("component"), component) and \
                _exclusion_matches(ex.get("cve_id"), cve_id):
            return ex.get("reason") or "excluded"
    return None


def build_recommended_fix(component, fixed_version, advisory_url):
    if fixed_version and str(fixed_version).strip().lower() not in ("", "none", "n/a"):
        return "Upgrade {} to {}".format(component, fixed_version)
    return "No fixed version published yet - review advisory: {}".format(
        advisory_url or "n/a"
    )


def _normalise(s):
    """Strip spaces, underscores, hyphens so 'splunk_db_connect' == 'Splunk DB Connect'."""
    return re.sub(r'[\s_\-]+', '', (s or '').lower())


def product_matches(component_name, product_field):
    name = _normalise(component_name)
    prod = _normalise(product_field)
    if component_name == "splunk_core":
        return any(_normalise(alias) in prod for alias in CORE_PRODUCT_ALIASES)
    return name in prod or prod in name


def emit_event(record):
    """Scripted inputs write events by printing to stdout."""
    print(json.dumps(record))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--severity", default="critical,high,medium")
    args = parser.parse_args()
    severities = [s.strip().capitalize() for s in args.severity.split(",") if s.strip()]

    service = connect()
    kv = service.kvstore[KVSTORE_COLLECTION].data
    sla_days = load_sla_days()
    exclusions = load_exclusions()

    components = get_installed_components(service)
    cves = get_disclosed_cves(service, severities)

    now = datetime.datetime.utcnow()
    confirmed_keys = set()

    for cve in cves:
        cve_id = cve.get(FIELD_MAP["cve_id"])
        product = cve.get(FIELD_MAP["product"])
        vrange = cve.get(FIELD_MAP["version_range"])
        severity = (cve.get(FIELD_MAP["severity"]) or "").strip().capitalize()
        if not cve_id or not product or severity not in severities:
            continue

        for comp in components:
            if not product_matches(comp["component"], product):
                continue

            match = is_version_affected(comp["version"], vrange)

            if match is None:
                # Unconfirmed match - never auto-alert. Split the two very
                # different root causes so ops can triage the right team:
                #   VersionUnknown - the installed app reports no version, so
                #     we cannot prove in/out of range (our inventory gap).
                #   ParseError     - the advisory's range itself is malformed
                #     (a disclosure-feed data-quality problem).
                # Tracked in the KV and emitted ONLY on entry to the state, so a
                # malformed advisory does not re-spam the index every run - same
                # emit-on-change discipline as confirmed findings.
                diag_status = ("VersionUnknown"
                               if str(comp["version"]).strip().lower() in ("", "unknown", "none")
                               else "ParseError")
                key = "{}::{}".format(cve_id, comp["component"])
                confirmed_keys.add(key)  # still live - don't let it auto-Resolve
                existing = kv.query(query=json.dumps({"_key": key}))
                rec = {
                    "_key": key,
                    "cve_id": cve_id,
                    "component": comp["component"],
                    "severity": severity,
                    "installed_version": comp["version"],
                    "version_range": vrange,
                    "status": diag_status,
                    "last_seen": now.isoformat(),
                    "first_detected": (existing[0].get("first_detected")
                                       if existing else now.isoformat()),
                }
                if not existing:
                    kv.insert(json.dumps(rec))
                    emit_event(dict(rec, transition=diag_status))
                elif existing[0].get("status") != diag_status:
                    kv.update(key, json.dumps(rec))
                    emit_event(dict(rec, transition=diag_status))
                else:
                    kv.update(key, json.dumps(rec))  # silent last_seen refresh
                continue

            if not match:
                continue  # confirmed NOT affected - dropped, never surfaced

            key = "{}::{}".format(cve_id, comp["component"])
            confirmed_keys.add(key)

            reason = excluded_reason(comp["component"], cve_id, exclusions)
            recommended_fix = build_recommended_fix(
                comp["component"],
                cve.get(FIELD_MAP["fixed_version"]),
                cve.get(FIELD_MAP["advisory_url"]),
            )

            existing = kv.query(query=json.dumps({"_key": key}))
            deadline = now + datetime.timedelta(days=sla_days.get(severity, 90))

            # "Fresh" = never seen before, OR previously seen only in an
            # unconfirmable diagnostic state (VersionUnknown/ParseError) and now
            # genuinely range-matches -> promote to a brand-new confirmed finding.
            prior_status = existing[0].get("status") if existing else None
            if (not existing) or prior_status in ("VersionUnknown", "ParseError"):
                record = {
                    "_key": key,
                    "cve_id": cve_id,
                    "component": comp["component"],
                    "severity": severity,
                    "cvss_score": cve.get(FIELD_MAP["cvss_score"]),
                    "installed_version": comp["version"],
                    "fixed_version": cve.get(FIELD_MAP["fixed_version"]),
                    "advisory_url": cve.get(FIELD_MAP["advisory_url"]),
                    "recommended_fix": recommended_fix,
                    "first_detected": now.isoformat(),
                    "sla_deadline": deadline.isoformat(),
                    "status": "Excluded" if reason else "Open",
                    "exclusion_reason": reason or "",
                    "last_seen": now.isoformat(),
                }
                if existing:
                    kv.update(key, json.dumps(record))
                else:
                    kv.insert(json.dumps(record))
                # Findings excluded at first detection still get a KV record
                # (so they're visible in the audit panel) but never raise a
                # transition the saved searches alert on.
                emit_event(dict(record, transition="Excluded" if reason else "New"))
            else:
                rec = existing[0]
                rec["last_seen"] = now.isoformat()
                rec.setdefault("recommended_fix", recommended_fix)

                if reason:
                    newly_excluded = rec.get("status") != "Excluded"
                    rec["status"] = "Excluded"
                    rec["exclusion_reason"] = reason
                    kv.update(rec["_key"], json.dumps(rec))
                    if newly_excluded:
                        emit_event(dict(rec, transition="Excluded"))
                    continue

                is_breached_now = now.isoformat() > rec["sla_deadline"]
                if is_breached_now:
                    rec["status"] = "Breached"
                kv.update(rec["_key"], json.dumps(rec))
                if is_breached_now:
                    # Fires every run once breached - intentional escalation,
                    # not a bug. Stops once status flips to Resolved below.
                    emit_event(dict(rec, transition="Breach"))

    # Resolution check - scoped to the severities this run covers, so a
    # critical-only run doesn't accidentally resolve open high/medium items.
    for rec in kv.query():
        if (
            rec.get("severity") in severities
            and rec["_key"] not in confirmed_keys
            and rec.get("status") != "Resolved"
        ):
            rec["status"] = "Resolved"
            rec["resolved_date"] = now.isoformat()
            kv.update(rec["_key"], json.dumps(rec))
            emit_event(dict(rec, transition="Resolved"))


if __name__ == "__main__":
    main()
