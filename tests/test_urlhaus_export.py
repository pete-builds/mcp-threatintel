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

from mcp_threatintel import db, poller, server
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


def _poll_at(conn, abuse, monkeypatch, days_ago, extra="", count=120):
    """Poll as if it were ``days_ago``, with the export of that time."""

    class Then(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - timedelta(days=days_ago)

    monkeypatch.setattr(poller, "datetime", Then)
    abuse["answer"] = _send(urlhaus_export(extra, count=count, newest_days=days_ago, oldest_days=days_ago + 30))
    return _poll(conn)


def test_a_damaged_row_that_the_next_export_has_whole_leaves_no_gap(conn, abuse):
    abuse["answer"] = _send(urlhaus_export(count=400))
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
    assert row["status"] == "ok" and row["last_request"] and row["unreadable"]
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
        assert db.claim_download(conn, "urlhaus", wait) is allowed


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
