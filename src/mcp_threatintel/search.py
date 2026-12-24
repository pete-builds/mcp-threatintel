"""Answer questions about many cached records, in the shape of the contract."""

import re
import sqlite3
from datetime import datetime

from mcp_threatintel import db
from mcp_threatintel import evidence as ev

IOC_FEEDS = ("feodo", "malwarebazaar", "threatfox", "urlhaus")
ALL_FEEDS = ("cisa_kev", *IOC_FEEDS[:2], "otx", *IOC_FEEDS[2:])

#: Records returned from each of indicators, reports and vulnerabilities.
MAX_PER_KIND = 25

KEV_ONLY = (
    "The KEV catalog lists only vulnerabilities known to be exploited."
    " Not being listed does not mean a vulnerability is minor or unexploited."
)


def _chosen(source: str) -> tuple[str, ...] | None:
    """The feeds a ``source`` argument names, or None if it names none."""
    source = source.strip().lower()
    if not source:
        return ALL_FEEDS
    source = "cisa_kev" if source in ("cisa", "kev") else source
    return (source,) if source in ALL_FEEDS else None


def _unknown_source(query: dict) -> dict:
    return ev.envelope(query, "query_failed", [f"Unknown source. Use one of: {', '.join(ALL_FEEDS)}"])


def _feeds(conn: sqlite3.Connection) -> dict[str, dict]:
    return {f["source"]: f for f in db.get_feed_status(conn)}


def _answer(query, groups, feeds, sources, now, none_found, notes=(), text_search=False, **extra) -> dict:
    """Turn up to three lists of rows into one answer.

    Each list holds one row more than is returned, to show that more exist.
    """
    iocs, pulses, vulns = groups
    kept = [ev.observe(r, now) for r in iocs[:MAX_PER_KIND]]
    kept += [ev.observe_report(r) for r in pulses[:MAX_PER_KIND]]
    read_at = (feeds.get("cisa_kev") or {}).get("last_success")
    kept += [ev.observe_vulnerability(r, read_at) for r in vulns[:MAX_PER_KIND]]

    covered = ev.coverage(sources, feeds, now)
    status, reasons = ev.absence_status(covered, none_found)
    if kept:
        gaps = [c for c in covered if c["state"] not in ("current", "not_configured")]
        status, reasons = "found", reasons if gaps else []
    if text_search and (feeds.get(db.SEARCH_INDEX) or {}).get("status") != "ok":
        if status == "no_known_match":
            status, reasons = "insufficient_evidence", []
        reasons = [*reasons, "The search index is being rebuilt, so the newest records may be missing. Try again soon"]
    limitations = [ev.ABSENCE, ev.CACHE_SCOPE]
    if pulses:
        limitations.append(ev.COMMUNITY)
    if "cisa_kev" in sources:
        limitations.append(KEV_ONLY)
    return ev.envelope(
        query, status, [*reasons, *notes],
        observations=kept,
        truncated=any(len(group) > MAX_PER_KIND for group in groups),
        **extra, coverage=covered, limitations=limitations,
    )


def search(conn: sqlite3.Connection, text: str, now: datetime, source: str = "", days: int = 30) -> dict:
    """Find records by keyword that were seen in the last ``days`` days."""
    query = {"value": text[:2048], "source": source[:50], "days": days}
    sources = _chosen(source)
    if sources is None:
        return _unknown_source(query)
    if not any(c.isalnum() for c in text):
        return ev.envelope(query, "query_failed", ["The query has no letter or digit, so nothing was searched"])

    n = MAX_PER_KIND + 1
    # One feed, or "" for all of them.
    feed = sources[0] if len(sources) == 1 else ""
    iocs = pulses = vulns = []
    older = False
    if not feed or feed in IOC_FEEDS:
        iocs = db.search_iocs_fts(conn, text, feed, days, limit=n, now=now)
        older = db.has_older_iocs(conn, text, feed, days, now)
    if not feed or feed == "otx":
        pulses = db.search_pulses_fts(conn, text, days=days, limit=n, now=now)
        older = older or bool(db.search_pulses_fts(conn, text, days=days, limit=1, now=now, older=True))
    if not feed or feed == "cisa_kev":
        vulns = db.search_vulns_fts(conn, text, days=days, limit=n, now=now)
        older = older or bool(db.search_vulns_fts(conn, text, days=days, limit=1, now=now, older=True))
    notes = [f"Matches older than {days} days exist. Raise days to see them"] if older else []
    return _answer(
        query, (iocs, pulses, vulns), _feeds(conn), sources, now,
        f"Every searched source is current, and none has a match in the last {days} days",
        notes, text_search=True, older_matches=older,
    )


def search_reports(conn: sqlite3.Connection, text: str, now: datetime, tags: str = "") -> dict:
    """Find OTX pulses by keyword, of any age."""
    query = {"value": text[:2048], "tags": tags[:500]}
    if not any(c.isalnum() for c in text):
        return ev.envelope(query, "query_failed", ["The query has no letter or digit, so nothing was searched"])
    pulses = db.search_pulses_fts(conn, text, tags=tags, limit=MAX_PER_KIND + 1)
    return _answer(
        query, ([], pulses, []), _feeds(conn), ("otx",), now,
        "OTX is current, and no pulse matches", text_search=True,
    )


def recent(conn: sqlite3.Connection, source: str, now: datetime, hours: int = 24) -> dict:
    """What the feeds saw in the last ``hours`` hours."""
    query = {"source": source[:50], "hours": hours}
    sources = _chosen(source)
    if sources is None:
        return _unknown_source(query)
    feed = sources[0] if len(sources) == 1 else ""
    n = MAX_PER_KIND + 1
    iocs = pulses = vulns = []
    summary = {}
    if not feed or feed in IOC_FEEDS:
        iocs = db.get_recent_iocs(conn, feed, hours, limit=n, now=now)
        summary = db.get_recent_summary(conn, hours, feed, now)
    if not feed or feed == "otx":
        pulses = db.get_recent_pulses(conn, hours, limit=n, now=now)
    if not feed or feed == "cisa_kev":
        vulns = db.get_recent_vulns(conn, hours, limit=n, now=now)
    families = {s: [ev.clean_text(f, 60) for f in found["families"]] for s, found in summary.items()}
    return _answer(
        query, (iocs, pulses, vulns), _feeds(conn), sources, now,
        f"Every source is current, and none reports anything from the last {hours} hours",
        indicator_counts={s: found["count"] for s, found in summary.items()},
        untrusted_text={"top_malware_families": families},
    )


def look_up_cve(conn: sqlite3.Connection, cve_id: str, now: datetime) -> dict:
    """Is this CVE in CISA's catalog of exploited vulnerabilities?"""
    cve = cve_id.strip().upper()
    query = {"value": cve_id[:100], "normalized": cve[:100], "type": "cve"}
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve):
        return ev.envelope(query, "query_failed", ["Not a CVE id. One looks like CVE-2024-1234"])
    row = db.lookup_cve(conn, cve)
    answer = _answer(
        query, ([], [], [row] if row else []), _feeds(conn), ("cisa_kev",), now,
        "The KEV catalog is current and does not list this CVE",
    )
    if row:
        answer["reasons"].insert(0, "Listed in the KEV catalog: CISA has evidence of exploitation")
    answer["limitations"] = [KEV_ONLY]
    return answer


def feed_status(conn: sqlite3.Connection, now: datetime, live: dict[str, bool]) -> dict:
    """Can the cache be trusted right now?"""
    feeds = _feeds(conn)
    covered = ev.coverage(ALL_FEEDS, feeds, now)
    behind = [c for c in covered if c["state"] not in ("current", "not_configured")]
    details = []
    for c in covered:
        feed = feeds.get(c["source"]) or {}
        details.append({
            **c,
            "last_attempt": ev.iso(feed.get("last_sync")),
            "records_added": feed.get("records_added"),
            "records_total": feed.get("records_total"),
            # An error can quote what the feed sent.
            "untrusted_text": {"error": ev.clean_text(feed["error_message"], 300)} if feed.get("error_message") else {},
        })
    reasons = [f"{c['source']}: {c['state']}" for c in behind]
    # Behind for a minute is normal: every poll rebuilds it. Behind for a day is a fault.
    index = feeds.get(db.SEARCH_INDEX) or {}
    built = ev.parse_time(index.get("last_success"))
    if not built or now - built > ev.SYNC_MAX_AGE:
        reasons.append("The search index has not been rebuilt for a day, so searches miss new records")
    return ev.envelope(
        {}, "degraded" if reasons else "current", reasons or ["Every configured feed is current"],
        search_index={"complete": index.get("status") == "ok", "last_rebuilt": ev.iso(built)},
        cache=db.get_db_stats(conn), live_lookups_configured=live, coverage=details, limitations=[ev.CACHE_SCOPE],
    )
