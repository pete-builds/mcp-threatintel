"""Healthcheck for the poller container: has any feed synced lately?

It belongs to the poller and not to the server. A server that answers from an old
cache says so in every answer, and restarting it or rolling it back fixes nothing.
"""

import os
import sqlite3
import sys
from datetime import datetime, timezone

from mcp_threatintel import evidence as ev
from mcp_threatintel.search import ALL_FEEDS


def main() -> int:
    path = os.getenv("DB_PATH", "/data/threatintel.db")
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        try:
            rows = conn.execute("SELECT source, last_success FROM feed_sync").fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        print(f"cache not readable: {exc}")
        return 1
    synced = [when for source, value in rows if source in ALL_FEEDS and (when := ev.parse_time(value))]
    if synced and datetime.now(timezone.utc) - max(synced) <= ev.SYNC_MAX_AGE:
        return 0
    print("no feed has synced for 24 hours")
    return 1


if __name__ == "__main__":
    sys.exit(main())
