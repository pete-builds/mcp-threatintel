"""Threat intelligence feed poller.

Runs in a loop (default: hourly), pulling delta data from each feed
and upserting into the SQLite cache. Each source polls independently
so one failure doesn't block others.

Usage:
    python poller.py                    # Run once
    python poller.py --loop             # Run in loop (default: 3600s interval)
    python poller.py --loop --interval 1800  # Custom interval
"""

import argparse
import asyncio
import json
import logging
import os
import sqlite3
import time
from contextlib import aclosing
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

from mcp_threatintel.clients.abusech import URLhausClient, MalwareBazaarClient, ThreatFoxClient, FeodoClient
from mcp_threatintel.clients.otx import OtxClient
from mcp_threatintel.clients.cisa import CisaClient
from mcp_threatintel.db import init_db, migrate_cached_rows, normalize_ts, upsert_ioc, upsert_pulse, upsert_pulse_indicator, upsert_vulnerability, update_feed_sync, rebuild_fts, mark_index_behind, get_last_success, get_resume_point, set_resume_point, claim_download, holds_claim, get_last_read, clear_pulse_indicators, prune_vulnerabilities
from mcp_threatintel.evidence import SYNC_MAX_AGE, parse_record, parse_time
from mcp_threatintel.indicators import normalize_indicator

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(name)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("threatintel.poller")
# These log request URLs and response headers. The export URLs hold the key.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

DB_PATH = os.getenv("DB_PATH", "/data/threatintel.db")
ABUSECH_API_KEY = os.getenv("ABUSECH_API_KEY", "")

#: The URLhaus export holds about 30 days, and every day has thousands of URLs.
#: With fewer days than this in it, it is cut. Well below 30, because abuse.ch
#: does not promise an exact span.
URLHAUS_MIN_DAYS = 25
URLHAUS_MAX_AGE = timedelta(days=31)
#: abuse.ch asks for no more than one download every 5 minutes. The hourly loop
#: is far below that, but a container that keeps restarting is not.
EXPORT_MIN_INTERVAL = timedelta(minutes=5)
URLHAUS_TIMEOUT = 600
URLHAUS_BATCH = 2000
#: More unreadable rows than this, or than 1%, and the export is refused.
URLHAUS_MAX_UNREADABLE = 2000

#: The MalwareBazaar export holds 48 hours. An hour less, because its first and
#: last samples are not exactly 48 hours apart.
BAZAAR_SPAN = timedelta(hours=47)
#: Less than EXPORT_MIN_INTERVAL, so two downloads never overlap.
BAZAAR_TIMEOUT = 240
BAZAAR_API_TIMEOUT = 60

#: Bounds one poll of a large subscription. The next poll continues from there.
OTX_PAGES_PER_POLL = 100


GAP = "The feed published records that one read cannot return, so some were missed"


def _record_sync(conn, source: str, added: int, started: str, gap: bool, skipped: int = 0, complete: bool = True) -> None:
    notes = [GAP] if gap else []
    if skipped:
        notes.append(f"Skipped {skipped} unreadable rows")
    note = "; ".join(notes) or None
    if note:
        logger.warning("%s: %s", source, note)
    update_feed_sync(
        conn, source, added, status="partial" if note else "ok", error=note, started=started, complete=complete, gap=gap
    )


class Overtaken(Exception):
    """A newer download of the same feed has started."""


def _store_iocs(conn, iocs: list[dict], claim: str) -> int:
    if not holds_claim(conn, "urlhaus", claim):
        conn.rollback()
        raise Overtaken
    for ioc in iocs:
        upsert_ioc(conn, **ioc)
    conn.commit()
    return len(iocs)


def _stored_ids(conn, ids: set[str], since: datetime) -> set[str]:
    """Which of these URLhaus ids a read has stored whole, with a date after ``since``."""
    if not ids:
        return set()
    found = conn.execute(
        "SELECT id FROM (SELECT CASE WHEN json_valid(raw_json) THEN CAST(json_extract(raw_json, '$.id') AS TEXT) END AS id"
        f" FROM iocs WHERE source = 'urlhaus' AND last_seen >= ?) WHERE id IN ({','.join('?' * len(ids))})",
        (since.isoformat(), *sorted(ids)),
    )
    return {row[0] for row in found}


# A whole export answers two questions: does it reach back to the last whole
# read, and what became of the rows that read held? A row is held when it is
# unreadable for the first time and not stored yet. It can be damaged on the way,
# and whole next time.
#
#   This export                                          Status    Gap   last_success
#   ---------------------------------------------------  --------  ----  --------------------
#   does not reach back to the last whole read           partial   yes   its newest URL
#   has a held row whole, or unreadable again (that is
#     how abuse.ch publishes it)                         ok        -     its newest URL
#   lacks a held row, but reaches back to `reach`: the
#     row was withdrawn                                  ok        -     its newest URL
#   lacks a held row, and does not reach back that far   partial   yes   its newest URL
#   has rows to hold                                     partial   -     as the read before it
#   is older than the last whole read: settles a held
#     row that it has, holds its new unreadable rows       ok        -     does not move
#     and has or leaves held rows                          partial   -     does not move
#   is refused, or the download failed                   error     -     does not move
#   was overtaken by a newer download                    nothing more is stored
#
# With several at once, each does its part and "partial" wins. A gap keeps the
# feed "partial" for 30 days (evidence.coverage), whatever the later reads say.
# Each held row has its own `reach`: the read before the one that held it, so the
# row is newer. An older-looking file holds its rows with the last read's end. With
# no such read, or a gap after it, `reach` is the end of that export's oldest day.


async def poll_urlhaus(conn):
    """Poll URLhaus for every URL added in the last 30 days.

    Rows are committed in batches, so a download that breaks off keeps what it
    brought. Only a whole export counts as a sync. See the table above.
    """
    now = datetime.now(timezone.utc)
    added = skipped = 0
    unreadable = set()
    claim = None
    days = set()
    oldest = newest = None
    batch = []
    client = None
    try:
        if not ABUSECH_API_KEY:
            raise ValueError("ABUSECH_API_KEY is not set")
        claim = claim_download(conn, "urlhaus", EXPORT_MIN_INTERVAL)
        if not claim:
            logger.info("urlhaus: read less than 5 minutes ago, skipping")
            return
        last = get_last_read(conn, "urlhaus")
        waiting = last.get("held", {})  # Each id with its reach. No release wrote it in another form.
        missing = set(waiting)
        client = URLhausClient(api_key=ABUSECH_API_KEY)
        async with asyncio.timeout(URLHAUS_TIMEOUT), aclosing(client.stream_recent()) as rows:
            async for ioc in rows:
                if isinstance(ioc, str):
                    skipped += 1
                    if skipped > URLHAUS_MAX_UNREADABLE:
                        raise ValueError(f"More than {URLHAUS_MAX_UNREADABLE} rows in the URLhaus export could not be read")
                    unreadable.add(ioc)
                    continue
                if missing:
                    missing.discard(json.loads(ioc["raw_json"])["id"])
                when = parse_time(ioc["first_seen"])
                # A strange date, past or future, says nothing about this file.
                if now - URLHAUS_MAX_AGE <= when <= now + timedelta(minutes=5):
                    days.add(when.date())
                    oldest = min(oldest or when, when)
                    newest = max(newest or when, when)
                batch.append(ioc)
                if len(batch) >= URLHAUS_BATCH:
                    added += _store_iocs(conn, batch, claim)
                    batch = []
        added += _store_iocs(conn, batch, claim)
        if skipped * 100 > added:
            raise ValueError(f"{skipped} of {added + skipped} rows in the URLhaus export could not be read")
        # Days and not the oldest date: one strange row must not make a cut file look whole.
        if len(days) < URLHAUS_MIN_DAYS:
            raise ValueError(f"URLhaus export is cut short: it covers {len(days)} days, not about 30")
        if now - newest > SYNC_MAX_AGE:
            raise ValueError("URLhaus export has no URL from the last 24 hours")

        newest = min(newest, now)  # The file can be hours old.
        new = unreadable - missing - set(last.get("settled", []))
        new -= _stored_ids(conn, new, now - URLHAUS_MAX_AGE)
        gone = missing - unreadable
        if last.get("covers") and newest < parse_time(last["covers"]):
            # A held row that is not in this file can be newer than the file, so it stays held.
            # A newer file looks older if its newest rows are unreadable, so those are held too.
            read = {**last, "held": {**{i: waiting[i] for i in sorted(gone)}, **dict.fromkeys(sorted(new), last["covers"])},
                    "settled": sorted({*last["settled"], *(unreadable - new)})}
            note = f"Skipped {skipped} unreadable rows, {len(new)} of them new" if unreadable else None
            if not update_feed_sync(conn, "urlhaus", added, status="partial" if read["held"] else "ok",
                                    error=note, complete=False, claim=claim, read=read):
                raise Overtaken
            logger.info("urlhaus: upserted %d IOCs from a file older than the last one", added)
            return
        # 0.5.0, run again after a rollback, leaves only last_success.
        before = parse_time(last.get("covers") or get_last_success(conn, "urlhaus"))
        gap = bool(before and oldest > before)
        if any(oldest > parse_time(waiting[i]) for i in gone):
            gap = True
        reach = before if before and oldest <= before else oldest + timedelta(days=1)
        notes = [GAP] if gap else []
        if unreadable:
            notes.append(f"Skipped {skipped} unreadable rows, {len(new)} of them new")
            logger.warning("urlhaus: %s", notes[-1])
        covered = before if new else newest
        recorded = update_feed_sync(
            conn, "urlhaus", added, status="partial" if gap or new else "ok",
            error="; ".join(notes) or None, started=covered and covered.isoformat(), complete=bool(covered),
            gap=gap, claim=claim,
            read={"covers": newest.isoformat(), "held": dict.fromkeys(sorted(new), reach.isoformat()),
                  "settled": sorted(unreadable - new)},
        )
        if not recorded:
            raise Overtaken
        logger.info("urlhaus: upserted %d IOCs", added)
    except Overtaken:
        logger.warning("urlhaus: a newer download has started, so this one does not count")
    except Exception as e:
        reason = str(e) or type(e).__name__  # A timeout has no text.
        logger.error("urlhaus poll failed: %s", reason)
        try:
            update_feed_sync(conn, "urlhaus", added, status="error", error=reason, claim=claim)
        except sqlite3.OperationalError as locked:  # The other feeds still get their turn.
            logger.error("urlhaus: could not record the failure: %s", locked)
    finally:
        if client:
            await client.close()


def _store_sample(conn, ioc: dict, from_api: bool = False) -> None:
    """Store one hash of a MalwareBazaar sample, and keep what the other source knows.

    The export wins, except for the fields that only the API has.
    """
    old = conn.execute(
        "SELECT last_seen, malware_family, threat_type, raw_json FROM iocs WHERE source = 'malwarebazaar' AND indicator = ?",
        (normalize_indicator(ioc["indicator"]),),
    ).fetchone()
    was = parse_record(old["raw_json"]) if old else {}
    new = parse_record(ioc["raw_json"])
    if old and was.get("sha256_hash") == new.get("sha256_hash"):  # Two samples can share an MD5.
        first, last = (new, was) if from_api else (was, new)
        merged = {**first, **{k: v for k, v in last.items() if v is not None or k not in first}}
        if from_api:
            merged.update({k: new[k] for k in ("last_seen", "tags", "intelligence") if new.get(k)})
            ioc = {**ioc, "malware_family": old["malware_family"] or ioc["malware_family"],
                   "threat_type": old["threat_type"] or ioc["threat_type"], "tags": ioc["tags"] or None}
        seen = [when for when in (old["last_seen"], normalize_ts(ioc["last_seen"])) if parse_time(when)]
        ioc = {**ioc, "last_seen": max(seen, default=None), "raw_json": json.dumps(merged)}
    elif was and from_api:
        return
    upsert_ioc(conn, **ioc)


async def _add_from_api(conn, client: MalwareBazaarClient) -> None:
    """Add what the export lacks, above all the tags, to the latest samples.

    An extra: if it fails, the export was still read, and the feed stays as it is.
    """
    try:
        async with asyncio.timeout(BAZAAR_API_TIMEOUT):
            iocs = await client.get_recent()
        for ioc in iocs:
            _store_sample(conn, ioc, from_api=True)
        conn.commit()
    except Exception as e:
        conn.rollback()
        # Only the type: the text of an httpx error can hold a header, and so the key.
        logger.warning("malwarebazaar: no tags for the latest samples: %s", type(e).__name__)


async def poll_malwarebazaar(conn):
    """Poll MalwareBazaar for every sample added in the last 48 hours.

    An export that does not reach back to the last read leaves a gap if that read
    is older than the export's span. If it is not, the export is cut short: that is
    an error, and the next one makes up for it.

    After the first read, an unreadable row keeps ``last_success`` where it is. If a
    later export has the row whole, all is well. If the row leaves the export
    unread, that is a gap. The first read sets ``last_success`` in any case, or an
    outage after it would leave no gap. So an unreadable row in that read is
    reported while the export lists it, and is no gap when it leaves.
    """
    now = datetime.now(timezone.utc)
    iocs = []
    dates = []
    added = skipped = 0
    client = None
    try:
        if not ABUSECH_API_KEY:
            raise ValueError("ABUSECH_API_KEY is not set")
        if not claim_download(conn, "malwarebazaar", EXPORT_MIN_INTERVAL):
            logger.info("malwarebazaar: read less than 5 minutes ago, skipping")
            return
        client = MalwareBazaarClient(api_key=ABUSECH_API_KEY)
        async with asyncio.timeout(BAZAAR_TIMEOUT), aclosing(client.stream_recent()) as rows:
            async for row in rows:
                if isinstance(row, str):
                    skipped += 1
                    continue
                iocs.extend(row)
                when = parse_time(row[0]["first_seen"])
                # A strange date, past or future, says nothing about this file.
                if now - timedelta(hours=49) <= when <= now + timedelta(minutes=5):
                    dates.append(when)
        for ioc in iocs:
            _store_sample(conn, ioc)
        conn.commit()
        added = len(iocs)
        if not dates:
            raise ValueError("MalwareBazaar export has no readable sample from the last 48 hours")
        last = parse_time(get_last_success(conn, "malwarebazaar"))
        gap = bool(last and min(dates) > last)
        if gap and now - last < BAZAAR_SPAN:
            raise ValueError("MalwareBazaar export is cut short: it does not reach back to the last read")
        # The file can be older than this poll, and than the file before it.
        covered = min(max(dates), now)
        _record_sync(
            conn, "malwarebazaar", added, max(covered, last or covered).isoformat(), gap, skipped,
            complete=not skipped or not last,
        )
        logger.info("malwarebazaar: upserted %d IOCs", added)
        await _add_from_api(conn, client)
    except Exception as e:
        reason = str(e) or type(e).__name__  # A timeout has no text.
        logger.error("malwarebazaar poll failed: %s", reason)
        update_feed_sync(conn, "malwarebazaar", added, status="error", error=reason)
    finally:
        if client:
            await client.close()


def _days_to_cover(conn, source: str) -> tuple[int, bool]:
    """Days to ask for so an outage leaves no gap, and whether it still does.

    ThreatFox allows 1 to 7.
    """
    last = parse_time(get_last_success(conn, source))
    if not last:
        return 7, False
    days = max((datetime.now(timezone.utc) - last).days + 1, 1)
    return min(days, 7), days > 7


async def poll_threatfox(conn):
    """Poll ThreatFox for recent IOCs."""
    started = datetime.now(timezone.utc).isoformat()
    try:
        client = ThreatFoxClient(api_key=ABUSECH_API_KEY)
        days, gap = _days_to_cover(conn, "threatfox")
        iocs = await client.get_recent(days=days)
        added = 0
        for ioc in iocs:
            upsert_ioc(conn, **ioc)
            added += 1
        conn.commit()
        _record_sync(conn, "threatfox", added, started, gap)
        logger.info("threatfox: upserted %d IOCs", added)
        await client.close()
    except Exception as e:
        logger.error("threatfox poll failed: %s", e)
        update_feed_sync(conn, "threatfox", 0, status="error", error=str(e))


async def poll_feodo(conn):
    """Poll Feodo Tracker for C2 blocklist."""
    try:
        client = FeodoClient()
        iocs = await client.get_blocklist()
        added = 0
        for ioc in iocs:
            upsert_ioc(conn, **ioc)
            added += 1
        conn.commit()
        update_feed_sync(conn, "feodo", added)
        logger.info("feodo: upserted %d IOCs", added)
        await client.close()
    except Exception as e:
        logger.error("feodo poll failed: %s", e)
        update_feed_sync(conn, "feodo", 0, status="error", error=str(e))


async def poll_otx(conn):
    """Poll AlienVault OTX for subscribed pulses."""
    api_key = os.getenv("OTX_API_KEY")
    if not api_key:
        logger.warning("otx: OTX_API_KEY not set, skipping")
        update_feed_sync(conn, "otx", 0, status="not_configured", error="OTX_API_KEY not set", complete=False)
        return

    # Resume from the last read that finished, not the last one tried. Each page
    # is committed with its number, so a failure costs one page and not the read.
    modified_since = get_last_success(conn, "otx")
    page, window_start = get_resume_point(conn, "otx")
    first_page = page
    last_page = page + OTX_PAGES_PER_POLL - 1
    added = skipped = 0
    more = True
    failure = None
    client = OtxClient(api_key)
    try:
        while more and page <= last_page:
            pulses, more = await client.get_subscribed_page(page, modified_since)
            stored = sum(_store_pulse(conn, client, p) for p in pulses)
            if not stored and len(pulses) >= 10:
                raise ValueError("no pulse on this page could be read")
            added += stored
            skipped += len(pulses) - stored
            conn.commit()
            page += 1
    except Exception as e:
        logger.error("otx poll failed on page %d: %s", page, e)
        failure = f"Page {page}: {e}"
        # The resume page itself failed: the list got shorter, or that page is
        # broken. Start the window again, so new pulses on page 1 still arrive.
        if page == first_page:
            page = 1
    finally:
        await client.close()

    if not failure and skipped >= 10 and skipped > added:
        # Not a few bad records: this code does not know the format. Said only
        # after every page was read, so the readable pulses are cached.
        failure = f"Only {added} of {added + skipped} pulses could be read"
        if not more:
            page = 1
    notes = [failure] if failure else []
    if more and not failure:
        notes.append(f"Read is not finished: continues at page {page} next poll")
    if skipped:
        notes.append(f"Skipped {skipped} malformed pulses")
    status = "error" if failure else "partial" if notes else "ok"
    finished = not more and not failure
    update_feed_sync(
        conn, "otx", added, status=status, error="; ".join(notes) or None,
        started=window_start, complete=finished,
    )
    if finished:
        set_resume_point(conn, "otx", None, None)
    else:
        set_resume_point(conn, "otx", page, window_start)
    logger.info("otx: upserted %d pulses, skipped %d", added, skipped)


def _store_pulse(conn, client, pulse) -> bool:
    """Store one pulse, whole or not at all.

    A malformed one is skipped so it cannot block the feed.
    """
    conn.execute("SAVEPOINT pulse")
    try:
        shaped = client.shape_pulse(pulse)
        indicators = client.shape_indicators(pulse["id"], pulse.get("indicators") or [])
        upsert_pulse(conn, shaped)
        # The author may have withdrawn an indicator since the last read.
        clear_pulse_indicators(conn, pulse["id"])
        for pulse_id, indicator, ioc_type in indicators:
            upsert_pulse_indicator(conn, pulse_id, indicator, ioc_type)
    except (
        # ValueError covers text that is not valid Unicode.
        AttributeError, KeyError, TypeError, ValueError, OverflowError,
        # Bad values only. OperationalError (locked, disk full) must propagate.
        sqlite3.IntegrityError, sqlite3.InterfaceError, sqlite3.ProgrammingError,
    ) as e:
        logger.warning("otx: skipped a malformed pulse: %s", type(e).__name__)
        conn.execute("ROLLBACK TO pulse")
        return False
    finally:
        conn.execute("RELEASE pulse")
    return True


async def poll_cisa_kev(conn):
    """Poll CISA KEV catalog."""
    try:
        client = CisaClient()
        vulns = await client.get_kev_catalog()
        added = 0
        for v in vulns:
            upsert_vulnerability(conn, v)
            added += 1
        withdrawn = prune_vulnerabilities(conn, {v["cve_id"] for v in vulns})
        if withdrawn:
            logger.info("cisa_kev: dropped %d withdrawn CVEs", withdrawn)
        conn.commit()
        update_feed_sync(conn, "cisa_kev", added)
        logger.info("cisa_kev: upserted %d vulnerabilities", added)
        await client.close()
    except Exception as e:
        logger.error("cisa_kev poll failed: %s", e)
        update_feed_sync(conn, "cisa_kev", 0, status="error", error=str(e))


async def poll_all():
    """Run all feed polls."""
    conn = init_db(DB_PATH)
    logger.info("=== Starting poll cycle ===")
    start = time.monotonic()
    migrate_cached_rows(conn)
    mark_index_behind(conn)

    # Poll all feeds (sequentially to be kind to rate limits)
    await poll_urlhaus(conn)
    await poll_malwarebazaar(conn)
    await poll_threatfox(conn)
    await poll_feodo(conn)
    await poll_otx(conn)
    await poll_cisa_kev(conn)

    # Rebuild FTS indexes
    try:
        rebuild_fts(conn)
        logger.info("FTS indexes rebuilt")
    except Exception as e:
        logger.error("FTS rebuild failed: %s", e)

    elapsed = time.monotonic() - start
    logger.info("=== Poll cycle complete in %.1fs ===", elapsed)
    conn.close()


def main():
    parser = argparse.ArgumentParser(description="Threat intel feed poller")
    parser.add_argument("--loop", action="store_true", help="Run in continuous loop")
    parser.add_argument("--interval", type=int, default=3600, help="Loop interval in seconds (default: 3600)")
    args = parser.parse_args()

    if args.loop:
        logger.info("Starting poller loop (interval: %ds)", args.interval)
        while True:
            asyncio.run(poll_all())
            logger.info("Sleeping %ds until next poll...", args.interval)
            time.sleep(args.interval)
    else:
        asyncio.run(poll_all())


if __name__ == "__main__":
    main()
