"""The MalwareBazaar export: no gap between polls, and the key in its URL stays secret.

The export holds 48 hours. Everything here is synthetic.
"""

import asyncio
import json
import os
import subprocess
import sys
import time
import traceback
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import BAZAAR_HEADER, KEY, _drop, _echo, _redirect, _send, bazaar_export, bazaar_row

from mcp_threatintel import db, poller, server
from mcp_threatintel.clients import abusech

SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.fixture()
def conn(tmp_path):
    c = db.init_db(str(tmp_path / "t.db"))
    yield c
    c.close()


def _ago(hours):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


def _poll(conn, abuse, answer=None):
    if answer:
        abuse["answer"] = answer
    asyncio.run(poller.poll_malwarebazaar(conn))
    return dict(conn.execute("SELECT * FROM feed_sync WHERE source = 'malwarebazaar'").fetchone())


def _poll_after(conn, abuse, hours, body):
    """Poll ``hours`` after a whole read."""
    db.update_feed_sync(conn, "malwarebazaar", 0, started=_ago(hours))
    return _poll(conn, abuse, _send(body))


def _count(conn):
    return conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]


def _bad(n, age_hours=1):
    return bazaar_row(n, age_hours).replace('"Mozi"', '"Mo"zi"')


# --- No gap between polls -------------------------------------------------


def test_more_than_100_samples_in_an_hour_are_all_stored(conn, abuse):
    burst = "".join(bazaar_row(1000 + n, n / 300) for n in range(250))
    row = _poll_after(conn, abuse, 1, bazaar_export(burst))
    assert abuse["paths"] == [f"/v2/files/exports/{KEY}/recent.csv"]
    assert (row["status"], row["last_gap"], row["records_added"]) == ("ok", None, 3 * (97 + 250))
    assert all(db.lookup_indicator(conn, f"{1000 + n:064x}") for n in range(250))


def test_one_sample_is_found_by_each_of_its_hashes(conn, abuse):
    only_sha256 = bazaar_row(501, 1).replace(f'"{501:032x}"', '"n/a"').replace(f'"{501:040x}"', '""')
    _poll(conn, abuse, _send(bazaar_export(bazaar_row(500, 1) + only_sha256)))
    for length, kind in ((64, "sha256"), (32, "md5"), (40, "sha1")):
        (row,) = db.lookup_indicator(conn, f"{500:0{length}x}")
        assert (row["type"], row["malware_family"], row["threat_type"]) == (f"hash_{kind}", "Mozi", "exe")
        assert row["first_seen"] == row["last_seen"] and row["first_seen"].endswith("+00:00")
        record = json.loads(row["raw_json"])
        assert (record["sha256_hash"], record["file_name"], record["clamav"]) == (f"{500:064x}", "a, b.exe", None)
        assert "," not in record["first_seen"] and record["file_type"] == "exe"
    assert len(db.lookup_indicator(conn, f"{501:064x}")) == 1
    assert _count(conn) == 3 * 98 + 1


@pytest.mark.parametrize("hours,status", [(1, "ok"), (24, "ok"), (46, "ok"), (49, "partial"), (720, "partial")])
def test_only_an_outage_longer_than_the_export_is_a_gap(conn, abuse, hours, status):
    row = _poll_after(conn, abuse, hours, bazaar_export())
    assert (row["status"], bool(row["last_gap"])) == (status, status == "partial")
    assert row["last_success"] > _ago(0.1)
    assert _count(conn) == 3 * 97


def test_a_gap_is_recorded_once(conn, abuse):
    gap = _poll_after(conn, abuse, 72, bazaar_export())["last_gap"]
    row = _poll(conn, abuse)
    assert (row["status"], row["last_gap"]) == ("ok", gap)


def test_a_sample_keeps_the_tags_it_had(conn, abuse):
    db.upsert_ioc(
        conn, indicator=f"{500:064x}", type="hash_sha256", source="malwarebazaar", first_seen="2026-12-01",
        last_seen=None, tags="elf,Mozi", confidence=None, malware_family="Mozi", threat_type="elf", raw_json="{}",
    )
    _poll(conn, abuse, _send(bazaar_export(bazaar_row(500, 1))))
    assert db.lookup_indicator(conn, f"{500:064x}")[0]["tags"] == "elf,Mozi"


# --- What a file covers ---------------------------------------------------


def test_an_old_file_covers_only_up_to_its_newest_sample(conn, abuse):
    row = _poll(conn, abuse, _send(bazaar_export(newest_hours=5)))
    assert row["status"] == "ok" and _ago(5.1) < row["last_success"] < _ago(4.9)


def test_a_file_older_than_the_last_one_does_not_move_the_covered_time_back(conn, abuse):
    before = _poll(conn, abuse, _send(bazaar_export()))["last_success"]
    row = _poll(conn, abuse, _send(bazaar_export(newest_hours=5)))
    assert (row["status"], row["last_success"]) == ("ok", before)


@pytest.mark.parametrize("age", [-9000, -0.05], ids=["a year ahead", "three minutes ahead"])
def test_a_sample_dated_ahead_does_not_move_the_covered_time_ahead(conn, abuse, age):
    row = _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, age), newest_hours=5)))
    assert row["last_success"] <= _ago(4.9 if age < -1 else 0)


def test_a_sample_with_a_strange_old_date_does_not_hide_a_gap(conn, abuse):
    assert _poll_after(conn, abuse, 72, bazaar_export(bazaar_row(900, 9000)))["last_gap"]


# --- An unreadable row ----------------------------------------------------


@pytest.mark.parametrize("bad", [
    _bad(900), '"half a row\r\n', bazaar_row(900, 1, "not a hash"), bazaar_row(900, 1, "a" * 63),
    bazaar_row(900, 1).replace('"20', '"x'),
], ids=["quotes", "half", "no hash", "short hash", "no date"])
def test_an_unreadable_row_is_reported_and_costs_nothing_else(conn, abuse, bad):
    before = _ago(1)
    db.update_feed_sync(conn, "malwarebazaar", 0, started=before)
    row = _poll(conn, abuse, _send(bazaar_export(bad)))
    assert (row["status"], row["error_message"]) == ("partial", "Skipped 1 unreadable rows")
    assert (row["last_success"], row["last_gap"], _count(conn)) == (before, None, 3 * 97)
    # The next export has it whole.
    row = _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1))))
    assert (row["status"], row["last_gap"]) == ("ok", None) and row["last_success"] > before
    assert db.lookup_indicator(conn, f"{900:064x}")


def test_a_row_that_leaves_the_export_unread_is_a_gap(conn, abuse):
    db.update_feed_sync(conn, "malwarebazaar", 0, started=_ago(49))
    conn.execute("UPDATE feed_sync SET status = 'partial'")  # Unreadable in every export since then.
    row = _poll(conn, abuse, _send(bazaar_export()))
    assert row["status"] == "partial" and row["last_gap"]


# --- A broken answer ------------------------------------------------------

WHOLE = bazaar_export()
BROKEN = {
    "cut short": _send(WHOLE[:-500], declared=len(WHOLE)),
    "cut in a row, length not given": _send(WHOLE[:-30], declared=0),
    "cut between rows": _send(bazaar_export(oldest_hours=0.5)),
    "connection dropped": _drop,
    "empty": _send(b""),
    "no rows": _send(BAZAAR_HEADER.encode()),
    "only unreadable rows": _send(BAZAAR_HEADER.encode() + b'"half a row\r\n' * 5),
    "a web page": _send(b"<html>maintenance</html>\n"),
    "the key refused": _send(b'{"query_status": "unknown_auth_key"}'),
    "other columns": _send(WHOLE.replace(b"first_seen_utc", b"renamed")),
    "days old": _send(bazaar_export(newest_hours=60, oldest_hours=108)),
    "refused": _send(b"", 403),
    "redirected": _redirect,
}


@pytest.mark.parametrize("answer", BROKEN.values(), ids=BROKEN)
def test_a_broken_export_is_not_a_sync_and_removes_nothing(conn, abuse, answer):
    _poll(conn, abuse, _send(bazaar_export()))
    before = _ago(1)
    conn.execute("UPDATE feed_sync SET last_success = ?", (before,))
    stored = {r[0] for r in conn.execute("SELECT indicator FROM iocs")}
    row = _poll(conn, abuse, answer)
    assert row["status"] == "error" and row["error_message"]
    assert (row["last_success"], row["last_gap"]) == (before, None)
    assert stored <= {r[0] for r in conn.execute("SELECT indicator FROM iocs")}
    # The next whole export makes up for it.
    row = _poll(conn, abuse, _send(bazaar_export()))
    assert (row["status"], row["last_gap"]) == ("ok", None)


def test_an_export_that_is_too_large_is_dropped(conn, abuse, monkeypatch):
    monkeypatch.setattr(abusech, "BAZAAR_MAX_BYTES", 5000)
    row = _poll(conn, abuse, _send(WHOLE))
    assert row["error_message"] == "MalwareBazaar export is larger than expected" and _count(conn) == 0


def test_a_download_that_takes_too_long_is_dropped(conn, abuse, monkeypatch):
    assert poller.BAZAAR_TIMEOUT < poller.URLHAUS_TIMEOUT
    monkeypatch.setattr(poller, "BAZAAR_TIMEOUT", 0.3)

    def drip(handler):
        handler.send_response(200)
        handler.end_headers()
        for _ in range(40):
            handler.wfile.write(b"#\n")
            time.sleep(0.05)

    row = _poll(conn, abuse, drip)
    assert (row["status"], row["error_message"]) == ("error", "TimeoutError")


# --- How often ------------------------------------------------------------


def test_the_export_is_not_read_twice_in_five_minutes(conn, abuse, monkeypatch):
    monkeypatch.setattr(poller, "EXPORT_MIN_INTERVAL", timedelta(minutes=5))
    assert poller.BAZAAR_TIMEOUT < 300  # So two downloads cannot overlap.
    first = _poll(conn, abuse, _send(WHOLE))
    assert _poll(conn, abuse) == first and len(abuse["paths"]) == 1
    conn.execute("UPDATE feed_sync SET last_request = ?", (_ago(1),))
    _poll(conn, abuse)
    assert len(abuse["paths"]) == 2


def test_without_a_key_nothing_is_sent(conn, abuse, monkeypatch):
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", "")
    assert _poll(conn, abuse)["error_message"] == "ABUSECH_API_KEY is not set"
    assert abuse["paths"] == []


# --- The key --------------------------------------------------------------

ANSWERS = {
    "whole": _send(WHOLE),
    "redirected": _redirect,
    "refused": _send(b"", 403),
    "server error": _send(b"", 500),
    "cut short": _send(WHOLE[:-500], declared=len(WHOLE)),
    "connection dropped": _drop,
    "page that repeats the address": _echo,
}


@pytest.mark.parametrize("answer", ANSWERS.values(), ids=ANSWERS)
async def test_the_key_is_not_in_the_cache_or_in_an_answer(abuse, tmp_path, monkeypatch, answer):
    path = str(tmp_path / "s.db")
    conn = db.init_db(path)
    db.migrate_cached_rows(conn)
    abuse["answer"] = answer
    await poller.poll_malwarebazaar(conn)
    assert len(abuse["paths"]) == 1 and KEY in abuse["paths"][0]  # It was sent, once: no redirect followed.
    assert KEY not in "\n".join(conn.iterdump())
    monkeypatch.setattr(server, "DB_PATH", path)
    status = await getattr(server.get_feed_status, "fn", server.get_feed_status)()
    found = await getattr(server.lookup_ioc, "fn", server.lookup_ioc)(f"{7:064x}")
    assert "malwarebazaar" in status and KEY not in status + found
    if answer is ANSWERS["whole"]:
        evidence_id = json.loads(found)["observations"][0]["evidence_id"]
        record = await getattr(server.get_evidence, "fn", server.get_evidence)(evidence_id)
        assert "Mozi" in record and KEY not in record
    conn.close()


@pytest.mark.parametrize("answer", [a for n, a in ANSWERS.items() if n != "whole"], ids=[n for n in ANSWERS if n != "whole"])
def test_the_key_is_not_in_an_exception(abuse, answer):
    abuse["answer"] = answer

    async def read():
        client = abusech.MalwareBazaarClient(KEY)
        try:
            async for _ in client.stream_recent():
                pass
        finally:
            await client.close()

    with pytest.raises(abusech.FeedError, match="MalwareBazaar") as caught:
        asyncio.run(read())
    exc = caught.value
    assert KEY not in "".join(traceback.format_exception(exc))
    assert exc.__cause__ is None and exc.__context__ is None


@pytest.mark.parametrize("answer", ANSWERS.values(), ids=ANSWERS)
def test_the_key_is_not_in_the_poller_output(abuse, tmp_path, answer):
    """In a process of its own, with the log setup that the container has."""
    abuse["answer"] = answer
    script = (
        "import asyncio, sys\n"
        "from mcp_threatintel import db, poller\n"
        "from mcp_threatintel.clients import abusech\n"
        "init = abusech.MalwareBazaarClient.__init__\n"
        "def local(self, *a, **k):\n"
        "    init(self, *a, **k)\n"
        "    self.base_url = sys.argv[2]\n"
        "abusech.MalwareBazaarClient.__init__ = local\n"
        "asyncio.run(poller.poll_malwarebazaar(db.init_db(sys.argv[1])))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "p.db"), abuse["url"]],
        env={**os.environ, "PYTHONPATH": str(SRC), "ABUSECH_API_KEY": KEY},
        capture_output=True, text=True, timeout=60,
    )
    output = done.stdout + done.stderr
    assert done.returncode == 0 and "malwarebazaar" in output
    assert KEY in abuse["paths"][0] and KEY not in output
