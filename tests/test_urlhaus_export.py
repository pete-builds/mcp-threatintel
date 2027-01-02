"""The URLhaus export: read whole or not counted, and the key in its URL stays secret.

A local HTTP server stands in for abuse.ch. Everything here is synthetic.
"""

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import URLHAUS_HEADER, urlhaus_export, urlhaus_row, urlhaus_rows

from mcp_threatintel import db, poller, search, server
from mcp_threatintel.clients import abusech
from mcp_threatintel.clients.base import BaseClient
from mcp_threatintel.evidence import coverage, make_evidence_id

KEY = "canary-key-5f1d"
SRC = Path(__file__).resolve().parent.parent / "src"


@pytest.fixture()
def conn(tmp_path):
    c = db.init_db(str(tmp_path / "t.db"))
    yield c
    c.close()


@pytest.fixture()
def abuse(monkeypatch):
    """The stand-in. ``state["answer"]`` writes the reply."""
    state = {"paths": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            state["paths"].append(self.path)
            try:
                state["answer"](self)
            except OSError:
                pass  # The client hung up, which some tests want.

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{httpd.server_port}"
    original = BaseClient.__init__

    def init(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.base_url = state["url"]

    monkeypatch.setattr(BaseClient, "__init__", init)
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", KEY)
    monkeypatch.setattr(poller, "URLHAUS_MIN_INTERVAL", timedelta(0))
    yield state
    httpd.shutdown()
    httpd.server_close()


def _send(body, code=200, declared=None, headers=()):
    """``declared`` is the Content-Length. 0 sends none, so the end is not marked."""

    def answer(handler):
        handler.send_response(code)
        for name, value in headers:
            handler.send_header(name, value)
        if declared != 0:
            handler.send_header("Content-Length", str(declared or len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    return answer


def _redirect(handler):
    _send(b"", 302, headers=[("Location", f"{handler.path}?again")])(handler)


def _drop(handler):
    handler.connection.close()


def _echo(handler):
    _send(f"<p>bad key in {handler.path}</p>".encode())(handler)


def _poll(conn):
    asyncio.run(poller.poll_urlhaus(conn))
    return dict(conn.execute("SELECT * FROM feed_sync WHERE source = 'urlhaus'").fetchone())


def _count(conn):
    return conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]


def _ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


# --- A whole export -------------------------------------------------------


def test_every_url_in_the_export_is_stored(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(count=4500))
    row = _poll(conn)
    assert abuse["paths"] == [f"/v2/files/exports/{KEY}/recent.csv"]
    assert (row["status"], row["records_added"], _count(conn)) == ("ok", 4500, 4500)
    (found,) = db.lookup_indicator(conn, "http://h7.example/a,b")
    assert (found["tags"], found["threat_type"]) == ("elf,Mozi", "malware_download")
    assert found["first_seen"] == found["last_seen"] and found["first_seen"].endswith("+00:00")
    record = json.loads(found["raw_json"])
    # The names that records from the API had.
    assert (record["id"], record["tags"], record["last_online"]) == ("7", ["elf", "Mozi"], None)
    assert record["date_added"] and record["urlhaus_reference"] == "https://urlhaus.abuse.ch/url/7/"


def test_the_export_is_stored_while_it_downloads(conn, abuse, tmp_path):
    rows = [r.encode() for r in urlhaus_rows(count=4500)]
    seen = []

    def answer(handler):
        handler.send_response(200)
        handler.end_headers()
        handler.wfile.write(URLHAUS_HEADER.encode() + b"".join(rows[:3000]))
        reader = sqlite3.connect(tmp_path / "t.db")
        deadline = time.monotonic() + 5
        while not (stored := _count(reader)) and time.monotonic() < deadline:
            time.sleep(0.02)
        reader.close()
        seen.append(stored)
        handler.wfile.write(b"".join(rows[3000:]))

    abuse["answer"] = answer
    assert _poll(conn)["status"] == "ok"
    assert seen == [poller.URLHAUS_BATCH] and _count(conn) == 4500


def test_a_few_malformed_rows_are_reported_and_cost_nothing_else(conn, abuse):
    rows = urlhaus_rows(count=400)
    bad = ['"1","2026-12-01 00:00:00"\r\n', rows[0].replace('"0"', '"x"', 1), rows[1].replace("h1", "\xff")]
    abuse["answer"] = _send((URLHAUS_HEADER + "".join(bad + rows)).encode("latin-1"))
    row = _poll(conn)
    assert (row["status"], row["records_added"]) == ("partial", 400)
    assert "Skipped 3" in row["error_message"]


def _bad(n, status="online"):
    return urlhaus_row(n, "http://bad.example/", 10).replace("online", status).replace('"someone"', '"some"one"')


def _poll_at(conn, abuse, monkeypatch, days_ago, extra="", count=120, file_age=0.0):
    """Poll as if it were ``days_ago``, with the export of ``file_age`` days before."""

    class Then(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - timedelta(days=days_ago)

    monkeypatch.setattr(poller, "datetime", Then)
    abuse["answer"] = _send(
        urlhaus_export(extra, count=count, newest_days=days_ago + file_age, oldest_days=days_ago + file_age + 30)
    )
    return _poll(conn)


def test_a_damaged_row_that_the_next_export_has_whole_leaves_no_gap(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(count=400, newest_days=1 / 24))
    before = _poll(conn)["last_success"]
    abuse["answer"] = _send(urlhaus_export(_bad(900), count=400))
    row = _poll(conn)
    assert (row["status"], row["last_success"]) == ("partial", before)
    abuse["answer"] = _send(urlhaus_export(urlhaus_row(900, "http://bad.example/", 10), count=400))
    row = _poll(conn)
    assert (row["status"], row["last_gap"]) == ("ok", None) and row["last_success"] > before


@pytest.mark.parametrize("extra", ["", _bad(902)])  # The read that finds the gap can be damaged too.
def test_a_damaged_row_that_left_the_export_unread_is_a_gap(conn, abuse, monkeypatch, extra):
    _poll_at(conn, abuse, monkeypatch, 31)
    assert _poll_at(conn, abuse, monkeypatch, 29.5, _bad(901))["last_gap"] is None
    row = _poll_at(conn, abuse, monkeypatch, 0, extra)  # The poller was down until now.
    assert row["status"] == "partial" and row["last_gap"]


def test_a_new_unreadable_row_every_hour_is_not_a_gap(conn, abuse, monkeypatch):
    hours = 24 * 30 + 5
    for hour in range(hours, -1, -1):
        row = _poll_at(conn, abuse, monkeypatch, hour / 24, _bad(1000 + hour))
        assert (row["status"], row["last_gap"]) == ("partial", None), hour
    assert row["last_success"] > _ago(1.5 / 24)


WHOLE_901 = urlhaus_row(901, "http://bad.example/", 29.75)
NO_ID = '"half a row\r\n'

# The table above poller.poll_urlhaus, row by row: polls as (days ago, extra row)
# and then the status, whether a gap is on record, and what last_success names.
READS = {
    "first read, all whole": ([(1, "")], "ok", False, 1),
    "first read, one row held": ([(1, _bad(901))], "partial", False, None),
    "nothing held, and it reaches the last read": ([(29, ""), (0, "")], "ok", False, 0),
    "nothing held, and it does not": ([(31, ""), (0, "")], "partial", True, 0),
    "first read held a row, and then an outage": ([(32, _bad(901)), (0, "")], "partial", True, 0),
    "the held row is whole now": ([(31, ""), (29.5, _bad(901)), (0, WHOLE_901)], "ok", False, 0),
    "the held row is unreadable again": ([(31, ""), (29.5, _bad(901)), (0, _bad(901))], "ok", False, 0),
    "the held row stays unreadable": ([(4, ""), (3, _bad(901)), (2, _bad(901)), (1, _bad(901))], "ok", False, 1),
    "the held row was withdrawn": ([(9, ""), (8, _bad(901)), (1, "")], "ok", False, 1),
    "the held row was withdrawn after the first read": ([(1, _bad(901)), (0.9, "")], "ok", False, 0.9),
    "the held row may have left unread": ([(31, ""), (29.5, _bad(901)), (0, "")], "partial", True, 0),
    "the same, with a read in the oldest day": ([(50, ""), (20.5, _bad(901)), (19.7, "")], "partial", True, 19.7),
    "the same after the first read": ([(20, _bad(901)), (0, "")], "partial", True, 0),
    "the held row was withdrawn after a gap": ([(60, ""), (20, _bad(901)), (19.9, "")], "ok", True, 19.9),
    "a held row without an id, next day": ([(3, ""), (2, NO_ID), (1, "")], "ok", False, 1),
    "a held row without an id, after an outage": ([(31, ""), (29.5, NO_ID), (0, WHOLE_901)], "partial", True, 0),
    "settled, and another row is new": ([(3, ""), (2, _bad(901)), (1, _bad(902))], "partial", False, 2),
    "a failed export changes nothing that is held": ([(3, ""), (2, _bad(901)), (1, None)], "error", False, 3),
    "held, failed, whole": ([(31, ""), (29.5, _bad(901)), (1, None), (0, WHOLE_901)], "ok", False, 0),
    "held, failed, may have left unread": ([(31, ""), (29.5, _bad(901)), (1, None), (0, "")], "partial", True, 0),
}


@pytest.mark.parametrize("polls,status,gap,covered", READS.values(), ids=READS)
def test_what_each_read_makes_of_the_feed(conn, abuse, monkeypatch, polls, status, gap, covered):
    for days_ago, extra in polls:
        # None: two bad rows in 120 are more than 1%, so the export is refused.
        row = _poll_at(conn, abuse, monkeypatch, days_ago, _bad(950) + _bad(951) if extra is None else extra)
    assert (row["status"], bool(row["last_gap"])) == (status, gap)
    if covered is None:
        assert row["last_success"] is None
    else:
        assert _ago(covered + 0.01) < row["last_success"] < _ago(covered - 0.01)


def test_a_feed_is_ok_again_after_a_gap(conn, abuse, monkeypatch):
    _poll_at(conn, abuse, monkeypatch, 32, _bad(901))
    assert _poll_at(conn, abuse, monkeypatch, 0.1)["last_gap"]
    assert _poll_at(conn, abuse, monkeypatch, 0)["status"] == "ok"
    feed = db.get_feed_status(conn)[0]
    for days, state in ((0, "partial"), (31, "current")):  # The gap counts for 30 days.
        now = datetime.now(timezone.utc) + timedelta(days=days)
        assert coverage(["urlhaus"], {"urlhaus": {**feed, "last_success": now.isoformat()}}, now)[0]["state"] == state


def test_the_result_of_a_read_is_saved_at_once(tmp_path, abuse):
    seen = []

    class Watched(sqlite3.Connection):
        def commit(self):
            super().commit()
            row = self.execute("SELECT * FROM feed_sync WHERE source = 'urlhaus'").fetchone()
            seen.append({k: v for k, v in dict(row or {}).items() if k not in ("last_sync", "last_request")})

    path = str(tmp_path / "t.db")
    db.init_db(path).close()
    conn = sqlite3.connect(path, factory=Watched)
    conn.row_factory = sqlite3.Row
    abuse["answer"] = _send(WHOLE)
    _poll(conn)
    abuse["answer"] = _send(urlhaus_export(_bad(900), count=400))
    seen.clear()
    _poll(conn)
    conn.close()
    assert len({json.dumps(row) for row in seen}) == 2  # Before, and after.


@pytest.mark.parametrize("late", [_send(urlhaus_export(count=400)), _send(b"", 500)], ids=["whole", "failed"])
def test_a_download_that_a_newer_one_overtook_does_not_count(conn, abuse, tmp_path, late):
    abuse["answer"] = _send(urlhaus_export(count=400))
    _poll(conn)
    newer = []

    def answer(handler):
        abuse["answer"] = _send(urlhaus_export(_bad(900), count=400))
        other = db.init_db(str(tmp_path / "t.db"))
        newer.append(_poll(other))
        other.close()
        late(handler)

    abuse["answer"] = answer
    row = _poll(conn)
    assert newer[0]["status"] == "partial" and row == newer[0]


def test_an_overtaken_download_stops_storing(conn, abuse, tmp_path):
    """It resumes late, with rows that have the same dates as the newer ones."""
    evil = urlhaus_row(902, "http://evil.example/x", 1)
    old = [r.encode() for r in urlhaus_rows(count=5000)]

    def answer(handler):
        handler.send_response(200)
        handler.end_headers()
        handler.wfile.write(URLHAUS_HEADER.encode() + b"".join(old[:2500]))
        reader = sqlite3.connect(tmp_path / "t.db")
        deadline = time.monotonic() + 5
        while not _count(reader) and time.monotonic() < deadline:
            time.sleep(0.02)
        reader.close()
        abuse["answer"] = _send(urlhaus_export(evil.replace("online", "offline")))
        other = db.init_db(str(tmp_path / "t.db"))
        _poll(other)
        other.close()
        handler.wfile.write(evil.encode() + b"".join(old[2500:]))

    abuse["answer"] = answer
    _poll(conn)
    assert json.loads(_evil(conn)["raw_json"])["url_status"] == "offline"
    assert not db.lookup_indicator(conn, "http://h4900.example/a,b")


def test_an_old_file_covers_only_up_to_its_newest_url(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(newest_days=20 / 24))
    row = _poll(conn)
    assert row["status"] == "ok" and _ago(20.1 / 24) < row["last_success"] < _ago(19.9 / 24)


@pytest.mark.parametrize("held,status,gap", [("", "ok", False), (_bad(901), "partial", True)])
def test_an_older_file_changes_nothing_that_is_recorded(conn, abuse, monkeypatch, held, status, gap):
    """It ends before the held row, and an outage follows."""
    _poll_at(conn, abuse, monkeypatch, 31)
    first = _poll_at(conn, abuse, monkeypatch, 29.5, held)
    read = db.get_last_read(conn, "urlhaus")
    older = _poll_at(conn, abuse, monkeypatch, 29.5, file_age=0.8)
    assert (older["status"], older["last_success"]) == (status, first["last_success"])
    assert db.get_last_read(conn, "urlhaus") == read
    assert bool(_poll_at(conn, abuse, monkeypatch, 0)["last_gap"]) is gap


def test_a_held_row_that_an_older_file_has_whole_is_settled(conn, abuse, monkeypatch):
    _poll_at(conn, abuse, monkeypatch, 31)
    _poll_at(conn, abuse, monkeypatch, 29.5, _bad(901))
    assert _poll_at(conn, abuse, monkeypatch, 29.5, WHOLE_901, file_age=0.8)["status"] == "ok"
    row = _poll_at(conn, abuse, monkeypatch, 0)  # The poller was down until now.
    assert (row["status"], row["last_gap"]) == ("ok", None)


@pytest.mark.parametrize("before", ["", _bad(901)])
def test_a_new_unreadable_row_in_a_file_that_looks_older_is_held(conn, abuse, monkeypatch, before):
    """The newest URL was withdrawn, and the one after it came damaged."""
    _poll_at(conn, abuse, monkeypatch, 31)
    first = _poll_at(conn, abuse, monkeypatch, 1, before)
    last = db.get_last_read(conn, "urlhaus")
    row = _poll_at(conn, abuse, monkeypatch, 0.9, _bad(902), file_age=0.2)
    assert (row["status"], row["last_success"]) == ("partial", first["last_success"])
    assert db.get_last_read(conn, "urlhaus") == {**last, "held": {**last["held"], "902": last["covers"]}}
    # Unreadable again: that is how abuse.ch publishes it.
    row = _poll_at(conn, abuse, monkeypatch, 0.8, before + _bad(902), count=400, file_age=0.3)
    assert row["status"] == "ok" and not db.get_last_read(conn, "urlhaus")["held"]


def test_each_held_row_has_its_own_reach(conn, abuse, monkeypatch):
    """902 was withdrawn. It was held after a later read than 901, which the last file has whole."""
    _poll_at(conn, abuse, monkeypatch, 31)
    _poll_at(conn, abuse, monkeypatch, 1, _bad(901))
    _poll_at(conn, abuse, monkeypatch, 0.9, _bad(902), file_age=0.2)
    row = _poll_at(conn, abuse, monkeypatch, 0, urlhaus_row(901, "http://bad.example/", 2))
    assert (row["status"], row["last_gap"]) == ("ok", None)


@pytest.mark.parametrize("file_age", [0.8, 0])  # In an older file, or in a newer one.
def test_a_stored_row_that_comes_damaged_again_is_not_held(conn, abuse, monkeypatch, file_age):
    _poll_at(conn, abuse, monkeypatch, 1.1, _bad(901))
    _poll_at(conn, abuse, monkeypatch, 1, urlhaus_row(901, "http://bad.example/", 3), file_age=file_age)
    for age in (0.1, 0.5):  # The file that held it again, and then an old one.
        assert _poll_at(conn, abuse, monkeypatch, 1, _bad(901), file_age=age)["status"] == "ok"


def test_one_held_row_that_may_have_left_unread_is_a_gap(conn, abuse, monkeypatch):
    """The last file reaches back far enough for 902, and not for 901."""
    _poll_at(conn, abuse, monkeypatch, 40)
    _poll_at(conn, abuse, monkeypatch, 31, _bad(901))
    _poll_at(conn, abuse, monkeypatch, 30.95, _bad(902), file_age=0.09)
    assert set(db.get_last_read(conn, "urlhaus")["held"]) == {"901", "902"}
    row = _poll_at(conn, abuse, monkeypatch, 1.1)
    assert row["status"] == "partial" and row["last_gap"]


@pytest.mark.parametrize("raw,status", [('{"id": 901}', "ok"), ("{'id': '901'}", "partial")])
def test_the_stored_ids_of_an_older_cache(conn, abuse, raw, status):
    """0.5.0 wrote ids as numbers too, and kept the first date of a URL that was listed again.

    Older builds wrote what is not JSON.
    """
    abuse["answer"] = _send(urlhaus_export(urlhaus_row(7, "http://old.example/", 20), count=400))
    _poll(conn)
    old = "UPDATE iocs SET raw_json = ?, first_seen = ? WHERE indicator LIKE '%old.example%'"
    assert conn.execute(old, (raw, _ago(60))).rowcount == 1
    conn.commit()
    abuse["answer"] = _send(urlhaus_export(_bad(901), count=400))
    row = _poll(conn)
    assert (row["status"], "could not" in (row["error_message"] or "")) == (status, False)


def test_a_url_dated_ahead_does_not_move_the_covered_time_ahead(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(urlhaus_row(900, "http://evil.example/x", -0.5)))
    assert _poll(conn)["last_success"] <= _ago(0)


def test_a_url_dated_ahead_does_not_make_an_old_file_fresh(conn, abuse):
    ahead = urlhaus_row(900, "http://evil.example/x", -0.5)
    abuse["answer"] = _send(urlhaus_export(ahead, newest_days=5))
    row = _poll(conn)
    assert row["status"] == "error" and "last 24 hours" in row["error_message"]


def test_a_row_without_an_id_keeps_its_name_when_its_state_changes(conn, abuse):
    # Made once: its date is taken from the clock.
    row = urlhaus_row("x", "http://bad.example/", 10)
    online = row.replace('"online","None"', '"online","2026-12-30 10:00:00"')
    assert online != row
    abuse["answer"] = _send(urlhaus_export(online, count=400))
    assert _poll(conn)["status"] == "partial"
    again = row.replace('"online","None"', '"offline","2026-12-30 11:00:00"')
    abuse["answer"] = _send(urlhaus_export(again, count=400))
    assert _poll(conn)["status"] == "ok"
    abuse["answer"] = _send(urlhaus_export(again + urlhaus_row("x", "http://new.example/", 10), count=400))
    assert "1 of them new" in _poll(conn)["error_message"]


def test_an_export_of_unreadable_rows_is_dropped_early(conn, abuse, monkeypatch):
    read = []

    async def rows(self):
        for n in range(20_000):
            read.append(n)
            yield str(n)

    monkeypatch.setattr(abusech.URLhausClient, "stream_recent", rows)
    assert _poll(conn)["status"] == "error"
    assert len(read) == 2001


def test_a_download_that_kills_the_process_is_the_last_attempt(conn, abuse, monkeypatch):
    abuse["answer"] = _send(WHOLE)
    _poll(conn)
    conn.execute("UPDATE feed_sync SET last_sync = ?", (_ago(1),))

    async def killed(self):
        raise KeyboardInterrupt
        yield

    monkeypatch.setattr(abusech.URLhausClient, "stream_recent", killed)
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(poller.poll_urlhaus(conn))
    feeds = {f["source"]: f for f in search.feed_status(conn, datetime.now(timezone.utc), {})["coverage"]}
    assert feeds["urlhaus"]["last_attempt"] > _ago(0.01)


# --- The cache of 0.5.0 ---------------------------------------------------

#: What the upsert of 0.5.0 sends, word for word.
SYNC_0_5_0 = """INSERT INTO feed_sync (source, last_sync, records_added, records_total,
             status, error_message, last_success, last_gap)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(source) DO UPDATE SET
             last_sync = excluded.last_sync,
             records_added = excluded.records_added,
             records_total = excluded.records_total,
             status = excluded.status,
             error_message = excluded.error_message,
             last_success = COALESCE(excluded.last_success, last_success),
             last_gap = COALESCE(excluded.last_gap, last_gap)
        """


def _sync_0_5_0(conn, source, days_ago, gap=False):
    at = _ago(days_ago)
    conn.execute(SYNC_0_5_0, (source, at, 1, 1, "partial" if gap else "ok", None, at, at if gap else None))
    conn.commit()


def _columns(conn):
    return [r[1] for r in conn.execute("PRAGMA table_info(feed_sync)")]


def test_an_upgrade_from_0_5_0_and_back(tmp_path, abuse):
    path = str(tmp_path / "live.db")
    old = sqlite3.connect(path)
    old.executescript(db.SCHEMA)
    added = _columns(old)[_columns(old).index("last_gap") + 1:]
    for column in added:  # 0.5.0 ends at last_gap.
        old.execute(f"ALTER TABLE feed_sync DROP COLUMN {column}")
    for source in ("urlhaus", "threatfox"):
        _sync_0_5_0(old, source, 0.1, gap=True)
    old.execute("INSERT INTO iocs (indicator, type, source, last_seen, raw_json)"
                " VALUES ('http://old.example/', 'url', 'urlhaus', ?, '{\"id\": \"5\"}')", (_ago(40),))
    old.execute("PRAGMA user_version = 3")
    old.commit()
    old.close()

    conn = db.init_db(path)
    db.migrate_cached_rows(conn)
    abuse["answer"] = _send(WHOLE)
    row = _poll(conn)
    assert (row["status"], row["last_gap"]) == ("ok", None)
    assert _count(conn) == 62 and db.lookup_indicator(conn, "http://old.example/")
    feeds = {f["source"]: f for f in db.get_feed_status(conn)}
    assert feeds["threatfox"]["last_gap"]  # Only URLhaus starts again.

    # Back to 0.5.0, which writes and reads only the columns it knows.
    for source in ("urlhaus", "search_index"):
        _sync_0_5_0(conn, source, 0)
    assert conn.execute("SELECT status FROM feed_sync WHERE source = 'urlhaus'").fetchone()[0] == "ok"
    conn.close()

    # And up again.
    conn = db.init_db(path)
    db.migrate_cached_rows(conn)
    row = _poll(conn)
    assert (row["status"], row["last_gap"]) == ("ok", None)
    conn.close()


@pytest.mark.parametrize("days,status", [(24, "error"), (25, "ok")])
def test_an_export_needs_25_days(conn, abuse, days, status):
    abuse["answer"] = _send(urlhaus_export(count=days, oldest_days=days - 1))
    assert _poll(conn)["status"] == status


def test_a_cache_from_0_5_0_gets_the_new_columns(tmp_path, abuse):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.execute(
        "CREATE TABLE feed_sync (source TEXT PRIMARY KEY, last_sync TEXT NOT NULL, records_added INTEGER,"
        " records_total INTEGER, status TEXT, error_message TEXT, last_success TEXT, resume_page INTEGER,"
        " window_start TEXT, last_gap TEXT)"
    )
    old.close()
    conn = db.init_db(path)
    abuse["answer"] = _send(WHOLE)
    row = _poll(conn)
    assert row["status"] == "ok" and row["last_request"] and row["last_read"]
    conn.close()


def test_equal_broken_rows_are_all_counted(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(count=400) + b'"half a row\r\n' * 5)
    row = _poll(conn)
    assert (row["status"], row["error_message"][:8]) == ("error", "5 of 405")


def test_a_row_that_is_always_unreadable_does_not_hold_the_feed(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(_bad(900), count=400))
    assert _poll(conn)["status"] == "partial"
    abuse["answer"] = _send(urlhaus_export(_bad(900, "offline"), count=400))  # The same row, another state.
    row = _poll(conn)
    assert (row["status"], row["last_gap"]) == ("ok", None) and row["last_success"]
    assert "Skipped 1 unreadable rows, 0 of them new" in row["error_message"]
    # A new one counts again.
    abuse["answer"] = _send(urlhaus_export(_bad(900) + _bad(901), count=400))
    assert _poll(conn)["status"] == "partial"


def test_a_whole_export_need_not_hold_exactly_30_days(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(oldest_days=28.9))
    row = _poll(conn)
    assert (row["status"], row["last_gap"]) == ("ok", None)


# --- One URL, two dates ---------------------------------------------------


def _evil(conn):
    return dict(conn.execute("SELECT * FROM iocs WHERE indicator = 'http://evil.example/x'").fetchone())


@pytest.mark.parametrize("newest_first", [True, False])
def test_the_newer_of_two_rows_for_one_url_stays_whole(conn, abuse, newest_first):
    new = urlhaus_row(902, "http://EVIL.example/x", 0.1).replace("elf,Mozi", "new")
    old = urlhaus_row(901, "http://evil.example/x", 9)
    abuse["answer"] = _send(urlhaus_export(new + old if newest_first else old + new))
    assert _poll(conn)["status"] == "ok"
    row = _evil(conn)
    assert (row["tags"], json.loads(row["raw_json"])["id"]) == ("new", "902")
    assert row["first_seen"] == row["last_seen"] > _ago(1)
    assert row["evidence_id"] == make_evidence_id("urlhaus", "http://evil.example/x", "902")
    assert "http://evil.example/x" in {r["indicator"] for r in db.get_recent_iocs(conn, hours=24)}


def test_a_status_change_with_the_same_date_is_stored(conn, abuse):
    online = urlhaus_row(902, "http://evil.example/x", 1)
    for row, status in ((online, "online"), (online.replace("online", "offline"), "offline")):
        abuse["answer"] = _send(urlhaus_export(row))
        _poll(conn)
        assert json.loads(_evil(conn)["raw_json"])["url_status"] == status


def _store(conn, source, first, last):
    db.upsert_ioc(
        conn, indicator="evil.example", type="domain", source=source, first_seen=first, last_seen=last, tags=None,
        confidence=None, malware_family=None, threat_type=None, raw_json=json.dumps({"seen": last}),
    )
    return dict(conn.execute("SELECT * FROM iocs").fetchone())


OTHERS = pytest.mark.parametrize("source", ["threatfox", "malwarebazaar", "feodo"])


@OTHERS
def test_another_feed_can_correct_a_date_back(conn, source):
    _store(conn, source, "2026-12-01", "2026-12-20")
    row = _store(conn, source, "2026-12-01", "2026-12-10")
    assert row["last_seen"].startswith("2026-12-10") and "2026-12-10" in row["raw_json"]


@OTHERS
def test_another_feed_keeps_its_first_seen(conn, source):
    _store(conn, source, "2026-12-01", "2026-12-10")
    assert _store(conn, source, "2026-12-05", "2026-12-20")["first_seen"].startswith("2026-12-01")


def test_an_old_export_moves_no_row_back(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(urlhaus_row(902, "http://evil.example/x", 0.1)))
    _poll(conn)
    before = _evil(conn)
    abuse["answer"] = _send(urlhaus_export(urlhaus_row(901, "http://evil.example/x", 9), newest_days=2))
    assert _poll(conn)["status"] == "error"
    assert _evil(conn) == before


def test_a_date_in_the_future_does_not_win(conn, abuse):
    real, strange = (urlhaus_row(n, "http://evil.example/x", age) for n, age in ((902, 1), (901, -400)))
    for rows in (real + strange, strange + real):
        conn.execute("DELETE FROM iocs")
        abuse["answer"] = _send(urlhaus_export(rows))
        _poll(conn)
        assert json.loads(_evil(conn)["raw_json"])["id"] == "902"


# --- Not a whole export ---------------------------------------------------

WHOLE = urlhaus_export()
NOT_WHOLE = {
    "cut short": _send(WHOLE[:-500], declared=len(WHOLE)),
    "cut in a row, length not given": _send(WHOLE[:-30], declared=0),
    "connection dropped": _drop,
    "empty": _send(b""),
    "no rows": _send(URLHAUS_HEADER.encode()),
    "a web page": _send(b"<html>maintenance</html>\n"),
    "other columns": _send(WHOLE.replace(b"dateadded", b"renamed")),
    "many unreadable rows": _send(WHOLE + b'"half a row\r\n' * 5),
    "old": _send(urlhaus_export(newest_days=2)),
    "only the last day": _send(urlhaus_export(oldest_days=1)),
    "only the last two hours": _send(urlhaus_export(oldest_days=2 / 24)),
    "cut, with one strange old row": _send(urlhaus_export(urlhaus_row(900, "http://h0.example/a,b", 29), oldest_days=1)),
    "old, with one row from the future": _send(urlhaus_export(urlhaus_row(900, "http://h0.example/a,b", -400), newest_days=2)),
    "refused": _send(b"", 403),
    "redirected": _redirect,
}


@pytest.mark.parametrize("answer", NOT_WHOLE.values(), ids=NOT_WHOLE)
def test_a_broken_export_is_not_a_sync_and_removes_nothing(conn, abuse, answer):
    abuse["answer"] = _send(WHOLE)
    assert _poll(conn)["status"] == "ok"
    before = _ago(1 / 24)
    conn.execute("UPDATE feed_sync SET last_success = ?", (before,))
    abuse["answer"] = answer
    row = _poll(conn)
    assert row["status"] == "error" and row["error_message"]
    assert (row["last_success"], row["last_gap"]) == (before, None)
    assert _count(conn) == 61
    # The next whole export makes up for it.
    abuse["answer"] = _send(WHOLE)
    row = _poll(conn)
    assert (row["status"], row["last_gap"]) == ("ok", None)


@pytest.mark.parametrize("name,limit", [("EXPORT_MAX_BYTES", 5000), ("EXPORT_MAX_LINE", 50)])
def test_an_export_that_is_too_large_is_dropped(conn, abuse, monkeypatch, name, limit):
    monkeypatch.setattr(abusech, name, limit)
    abuse["answer"] = _send(URLHAUS_HEADER.encode() + b"x" * 6000)
    assert "larger" in _poll(conn)["error_message"]


def test_a_finished_line_that_is_too_long_is_dropped(conn, abuse):
    long = urlhaus_row(900, "http://evil.example/" + "x" * 80_000, 1)
    abuse["answer"] = _send(urlhaus_export(long))
    row = _poll(conn)
    assert row["status"] == "error" and "larger" in row["error_message"]


async def test_a_long_line_inside_one_chunk_is_dropped():
    class Reply:
        async def aiter_bytes(self):
            yield urlhaus_export(urlhaus_row(900, "http://evil.example/" + "x" * 80_000, 1))

    with pytest.raises(abusech.FeedError, match="larger"):
        async for _ in abusech._read_export(Reply()):
            pass


def test_a_download_that_takes_too_long_is_dropped(conn, abuse, monkeypatch):
    monkeypatch.setattr(poller, "URLHAUS_TIMEOUT", 0.3)

    def drip(handler):
        handler.send_response(200)
        handler.end_headers()
        for _ in range(40):  # Never idle long enough for a read timeout.
            handler.wfile.write(b"#\n")
            time.sleep(0.05)

    abuse["answer"] = drip
    row = _poll(conn)
    assert (row["status"], row["error_message"]) == ("error", "TimeoutError")


def test_without_a_key_nothing_is_sent(conn, abuse, monkeypatch):
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", "")
    assert _poll(conn)["error_message"] == "ABUSECH_API_KEY is not set"
    assert abuse["paths"] == []


# --- How often ------------------------------------------------------------


def test_the_export_is_not_read_twice_in_five_minutes(conn, abuse, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", KEY)
    assert poller.URLHAUS_MIN_INTERVAL == timedelta(minutes=5)
    calls = []

    async def killed(self):
        calls.append(1)
        raise KeyboardInterrupt
        yield

    monkeypatch.setattr(abusech.URLhausClient, "stream_recent", killed)
    for _ in range(2):  # The first read kills the process. The restart must wait.
        try:
            asyncio.run(poller.poll_urlhaus(conn))
        except KeyboardInterrupt:
            pass
    assert len(calls) == 1
    conn.execute("UPDATE feed_sync SET last_request = ?", (_ago(1 / 24),))
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(poller.poll_urlhaus(conn))


def test_two_pollers_make_one_download(tmp_path, abuse, monkeypatch):
    monkeypatch.setattr(poller, "URLHAUS_MIN_INTERVAL", timedelta(minutes=5))
    abuse["answer"] = _send(WHOLE)
    for n in range(10):  # A race, so more than once.
        path = str(tmp_path / f"race{n}.db")
        db.init_db(path).close()
        abuse["paths"].clear()
        start = threading.Barrier(2)

        def run():
            own = db.init_db(path)
            start.wait()
            asyncio.run(poller.poll_urlhaus(own))
            own.close()

        threads = [threading.Thread(target=run) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(abuse["paths"]) == 1


def test_a_claim_made_just_after_this_poller_read_the_clock_counts(conn):
    wait = timedelta(minutes=5)
    assert db.claim_download(conn, "urlhaus", wait)
    for ahead, allowed in ((_ago(-1 / 86400), False), (_ago(-1), True)):  # A second. Then a clock set back a day.
        conn.execute("UPDATE feed_sync SET last_request = ?", (ahead,))
        assert bool(db.claim_download(conn, "urlhaus", wait)) is allowed


def test_a_missing_key_does_not_start_the_wait(conn, abuse, monkeypatch):
    monkeypatch.setattr(poller, "URLHAUS_MIN_INTERVAL", timedelta(minutes=5))
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", "")
    assert _poll(conn)["status"] == "error"
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", KEY)
    abuse["answer"] = _send(WHOLE)
    assert _poll(conn)["status"] == "ok"


def test_a_locked_cache_does_not_stop_the_other_feeds(conn, abuse, tmp_path, caplog):
    conn.execute("PRAGMA busy_timeout = 20")
    other = sqlite3.connect(tmp_path / "t.db")
    other.execute("BEGIN IMMEDIATE")
    asyncio.run(poller.poll_urlhaus(conn))  # Does not raise.
    assert "database is locked" in caplog.text and abuse["paths"] == []
    other.rollback()
    other.close()
    abuse["answer"] = _send(WHOLE)
    assert _poll(conn)["status"] == "ok"


def test_an_upgrade_forgets_the_gap_that_the_export_fills(conn, abuse):
    db.update_feed_sync(conn, "urlhaus", 1, gap=True)
    conn.execute("PRAGMA user_version = 3")

    def state():
        feeds = {f["source"]: f for f in db.get_feed_status(conn)}
        return coverage(["urlhaus"], feeds, datetime.now(timezone.utc))[0]["state"]

    assert state() == "partial"
    db.migrate_cached_rows(conn)
    assert state() == "never_synced"
    abuse["answer"] = _send(urlhaus_export(oldest_days=1))  # Does not fill it.
    _poll(conn)
    assert state() == "failed"
    abuse["answer"] = _send(WHOLE)
    _poll(conn)
    assert state() == "current"
    db.update_feed_sync(conn, "urlhaus", 1, gap=True)
    db.migrate_cached_rows(conn)  # Only once.
    assert state() == "partial"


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
    await poller.poll_urlhaus(conn)
    assert len(abuse["paths"]) == 1 and KEY in abuse["paths"][0]  # It was sent, once: no redirect followed.
    assert KEY not in "\n".join(conn.iterdump())
    monkeypatch.setattr(server, "DB_PATH", path)
    status = await getattr(server.get_feed_status, "fn", server.get_feed_status)()
    found = await getattr(server.lookup_ioc, "fn", server.lookup_ioc)("http://h7.example/a,b")
    assert "urlhaus" in status and KEY not in status + found
    if answer is ANSWERS["whole"]:
        evidence_id = json.loads(found)["observations"][0]["evidence_id"]
        record = await getattr(server.get_evidence, "fn", server.get_evidence)(evidence_id)
        assert "malware_download" in record and KEY not in record
    conn.close()


@pytest.mark.parametrize("answer", [a for n, a in ANSWERS.items() if n != "whole"], ids=[n for n in ANSWERS if n != "whole"])
def test_the_key_is_not_in_an_exception(abuse, answer):
    abuse["answer"] = answer

    async def read():
        client = abusech.URLhausClient(KEY)
        try:
            async for _ in client.stream_recent():
                pass
        finally:
            await client.close()

    with pytest.raises(abusech.FeedError) as caught:
        asyncio.run(read())
    exc = caught.value
    assert KEY not in "".join(traceback.format_exception(exc))
    # A logger that ignores "from None" would still walk this chain.
    assert exc.__cause__ is None and exc.__context__ is None


@pytest.mark.parametrize("answer", ANSWERS.values(), ids=ANSWERS)
def test_the_key_is_not_in_the_poller_output(abuse, tmp_path, answer):
    """In a process of its own, with the log setup that the container has."""
    abuse["answer"] = answer
    script = (
        "import asyncio, sys\n"
        "from mcp_threatintel import db, poller\n"
        "from mcp_threatintel.clients import abusech\n"
        "init = abusech.URLhausClient.__init__\n"
        "def local(self, *a, **k):\n"
        "    init(self, *a, **k)\n"
        "    self.base_url = sys.argv[2]\n"
        "abusech.URLhausClient.__init__ = local\n"
        "asyncio.run(poller.poll_urlhaus(db.init_db(sys.argv[1])))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "p.db"), abuse["url"]],
        env={**os.environ, "PYTHONPATH": str(SRC), "ABUSECH_API_KEY": KEY},
        capture_output=True, text=True, timeout=60,
    )
    output = done.stdout + done.stderr
    assert done.returncode == 0 and "urlhaus" in output
    assert KEY in abuse["paths"][0] and KEY not in output
