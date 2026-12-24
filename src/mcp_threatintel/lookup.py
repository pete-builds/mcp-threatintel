"""Answer indicator questions from the cache, in the shape of the contract."""

import re
import sqlite3
from datetime import datetime

from mcp_threatintel import db
from mcp_threatintel import evidence as ev
from mcp_threatintel.indicators import host_of, indicator_type, normalize_indicator

MAX_RELATED = 20


def look_up_indicator(conn: sqlite3.Connection, value: str, now: datetime) -> dict:
    """Assess one indicator."""
    normalized = normalize_indicator(value)
    ioc_type = indicator_type(normalized)
    query = {"value": value[:2048], "normalized": normalized[:2048], "type": ioc_type}
    if ioc_type is None:
        return ev.envelope(query, "query_failed", [
            "Not an IP, domain, URL, MD5, SHA-1 or SHA-256, so nothing was looked up."
            " Write an international name in its xn-- form."
        ])

    listed = _listings(conn, normalized, now)
    feeds = {f["source"]: f for f in db.get_feed_status(conn)}
    covered = ev.coverage(ev.SOURCES_FOR[ev.kind_of(ioc_type)], feeds, now)
    status, reasons = ev.assess(listed, covered, now)

    # Reported beside the status: a shared host is not bad because of one URL.
    host = host_of(normalized)
    if ioc_type == "url":
        related, more = _listings(conn, host, now) if host else [], False
        note = "The host of this URL is itself listed: look up the host too"
    else:
        rows, more = db.lookup_urls_on_host(conn, host, MAX_RELATED) if host else ([], False)
        related = [ev.observe(r, now) for r in rows]
        note = "Listed URLs exist on this host. That does not make the whole host malicious"
    if related:
        reasons.append(note)
    # An empty "related" needs the same honesty as an empty answer.
    related_kind = ev.kind_of(indicator_type(host or "")) if ioc_type == "url" else "url"
    related_covered = ev.coverage(ev.SOURCES_FOR.get(related_kind, ()), feeds, now) if host else []
    gaps = [c for c in related_covered if c["state"] not in ("current", "not_configured")]
    if gaps:
        states = ", ".join(f"{c['source']}: {c['state']}" for c in gaps)
        reasons.append(f"Related listings may be missing, no complete, current answer from {states}")

    limitations = [ev.ABSENCE, ev.CACHE_SCOPE]
    if any(o["source"] == "otx" for o in listed):
        limitations.append(ev.COMMUNITY)
    if status == "confirmed_malicious":
        limitations.append(ev.INDEPENDENCE)
    return ev.envelope(
        query, status, reasons,
        observations=ev.newest_first(listed)[: ev.MAX_OBSERVATIONS],
        observations_total=len(listed),
        related=ev.newest_first(related)[:MAX_RELATED],
        related_truncated=more or len(related) > MAX_RELATED,
        related_coverage=related_covered,
        coverage=covered,
        limitations=limitations,
    )


def _listings(conn: sqlite3.Connection, normalized: str, now: datetime) -> list[dict]:
    rows = db.lookup_indicator(conn, normalized) + db.lookup_indicator_in_pulses(conn, normalized)
    return [ev.observe(row, now) for row in rows]


def find_evidence(conn: sqlite3.Connection, evidence_id: str, now: datetime) -> dict:
    """The record behind an evidence id."""
    query = {"evidence_id": evidence_id[:100]}
    if not re.fullmatch(r"[a-z_]+:[0-9a-f]{16}", evidence_id):
        return ev.envelope(query, "query_failed", ["Not an evidence id. One looks like threatfox:6f1c9a0b2d3e4f50"])
    if not db.evidence_is_indexed(conn):
        return ev.envelope(query, "query_failed", ["The poller is still indexing the cache. Try again later"])
    if evidence_id.startswith("cisa_kev:"):
        row = db.vulnerability_by_evidence_id(conn, evidence_id)
        observation = row and ev.observe_vulnerability(row, db.get_last_success(conn, "cisa_kev"))
    elif row := db.row_by_evidence_id(conn, evidence_id):
        observation = ev.observe(row, now)
    else:
        row = evidence_id.startswith("otx:") and db.report_by_evidence_id(conn, evidence_id)
        observation = row and ev.observe_report(row)
    if not row:
        return ev.envelope(query, "not_in_cache", ["No cached record has this id. The source may have replaced it"])

    record = ev.parse_record(row.get("record") or row.get("raw_json"))
    if isinstance(record.get("indicators"), list):  # A pulse can hold thousands.
        record["indicators"] = f"{len(record['indicators'])} indicators, left out"
    observation["untrusted_text"]["record"] = ev.clean_record(record)
    return ev.envelope(query, "found", [], observations=[observation], limitations=[])
