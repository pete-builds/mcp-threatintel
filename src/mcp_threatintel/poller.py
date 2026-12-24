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
import logging
import os
import sqlite3
import time
from datetime import datetime, timezone

from dotenv import load_dotenv

from mcp_threatintel.clients.abusech import URLhausClient, MalwareBazaarClient, ThreatFoxClient, FeodoClient
from mcp_threatintel.clients.otx import OtxClient
from mcp_threatintel.clients.cisa import CisaClient
from mcp_threatintel.db import init_db, migrate_cached_rows, upsert_ioc, upsert_pulse, upsert_pulse_indicator, upsert_vulnerability, update_feed_sync, rebuild_fts, mark_index_behind, get_last_success, get_resume_point, set_resume_point, clear_pulse_indicators, prune_vulnerabilities

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(name)s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("threatintel.poller")

DB_PATH = os.getenv("DB_PATH", "/data/threatintel.db")
ABUSECH_API_KEY = os.getenv("ABUSECH_API_KEY", "")

#: Bounds one poll of a large subscription. The next poll continues from there.
OTX_PAGES_PER_POLL = 100


async def poll_urlhaus(conn):
    """Poll URLhaus for recent malicious URLs."""
    try:
        client = URLhausClient(api_key=ABUSECH_API_KEY)
        iocs = await client.get_recent(limit=1000)
        added = 0
        for ioc in iocs:
            upsert_ioc(conn, **ioc)
            added += 1
        conn.commit()
        update_feed_sync(conn, "urlhaus", added)
        logger.info("urlhaus: upserted %d IOCs", added)
        await client.close()
    except Exception as e:
        logger.error("urlhaus poll failed: %s", e)
        update_feed_sync(conn, "urlhaus", 0, status="error", error=str(e))


async def poll_malwarebazaar(conn):
    """Poll MalwareBazaar for recent malware samples."""
    try:
        client = MalwareBazaarClient(api_key=ABUSECH_API_KEY)
        iocs = await client.get_recent(limit=100)
        added = 0
        for ioc in iocs:
            upsert_ioc(conn, **ioc)
            added += 1
        conn.commit()
        update_feed_sync(conn, "malwarebazaar", added)
        logger.info("malwarebazaar: upserted %d IOCs", added)
        await client.close()
    except Exception as e:
        logger.error("malwarebazaar poll failed: %s", e)
        update_feed_sync(conn, "malwarebazaar", 0, status="error", error=str(e))


def _days_to_cover(conn, source: str) -> int:
    """Days to ask for so an outage leaves no gap. ThreatFox allows 1 to 7."""
    last = get_last_success(conn, source)
    if not last:
        return 7
    gap = datetime.now(timezone.utc) - datetime.fromisoformat(last)
    return min(max(gap.days + 1, 1), 7)


async def poll_threatfox(conn):
    """Poll ThreatFox for recent IOCs."""
    try:
        client = ThreatFoxClient(api_key=ABUSECH_API_KEY)
        iocs = await client.get_recent(days=_days_to_cover(conn, "threatfox"))
        added = 0
        for ioc in iocs:
            upsert_ioc(conn, **ioc)
            added += 1
        conn.commit()
        update_feed_sync(conn, "threatfox", added)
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
