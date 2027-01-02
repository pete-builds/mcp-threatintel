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
    """Broken in its first four fields."""
    return bazaar_row(n, age_hours).replace(f'"{n:064x}"', f'"{n:064x}"x')


def _named(n, name, age_hours=1):
    return bazaar_row(n, age_hours).replace("a, b.exe", name)


def _sample(n, age_hours=1, **fields):
    """A sample as the API sends it."""
    added = datetime.now(timezone.utc) - timedelta(hours=age_hours)
    return {
        "sha256_hash": f"{n:064x}", "md5_hash": f"{n:032x}", "sha1_hash": f"{n:040x}",
        "first_seen": f"{added:%Y-%m-%d %H:%M:%S}", "last_seen": None, "file_name": "api.exe", "file_size": 77,
        "file_type": "dll", "signature": "Other", "tags": ["GuLoader"], "reporter": "someone", **fields,
    }


def _api(*samples):
    return _send(json.dumps({"query_status": "ok", "data": samples}).encode())


def _found(conn, n):
    """The stored row of each hash of sample ``n``."""
    return [dict(r) for length in (64, 32, 40) for r in db.lookup_indicator(conn, f"{n:0{length}x}")]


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
    bazaar_row(900, 1).replace('"20', '"x'), _named(900, 'a"b').replace(f'"{900:064x}"', '"<b>"'), _named(900, 'a"b').replace('"20', '"x'),
], ids=["quotes", "half", "no hash", "short hash", "no date", "name and hash", "name and date"])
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


@pytest.mark.parametrize("bad", ["", _bad(900)], ids=["whole", "with an unreadable row"])
def test_an_outage_after_the_first_read_is_a_gap(conn, abuse, monkeypatch, bad):
    class Then(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - timedelta(hours=72)

    with monkeypatch.context() as then:
        then.setattr(poller, "datetime", Then)
        row = _poll(conn, abuse, _send(bazaar_export(bad, newest_hours=72, oldest_hours=119.9)))
    assert row["status"] == ("partial" if bad else "ok") and _ago(72.1) < row["last_success"] < _ago(71.9)
    assert _poll(conn, abuse, _send(bazaar_export()))["last_gap"]


BROKEN_NAMES = {
    "a quote": 'a"b.exe',
    "a quote and a comma": 'a","b.exe',
    "not UTF-8": "a\xff.exe",
    "a line break": "a\nb.exe",
    "two line breaks": "a\n\nb.exe",
    "a comment": 'a\n# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","file_name","file_type_guess","signature"',
    "many quoted fields and a line break": "a" + '","' * 12 + "\nb.exe",
    "a whole row": "a\n" + bazaar_row(950, 1).rstrip(),
    "the start of a row": "a\n" + bazaar_row(950, 1).split("a, b.exe")[0] + "x",
    "the start of a row, escaped": "a\n" + bazaar_row(950, 1).split("a, b.exe")[0].replace('"', '""') + "x",
}


@pytest.mark.parametrize("name", BROKEN_NAMES.values(), ids=BROKEN_NAMES)
def test_a_file_name_cannot_break_or_forge_a_sample(conn, abuse, name):
    db.update_feed_sync(conn, "malwarebazaar", 0, started=_ago(1))
    row = _poll(conn, abuse, _send(bazaar_export(_named(900, name) + bazaar_row(901, 1)).decode().encode("latin-1")))
    assert (row["status"], row["error_message"], row["last_gap"]) == ("ok", None, None)
    assert row["last_success"] > _ago(0.1)
    (sha256, *others) = _found(conn, 900)
    assert len(others) == 2 and sha256["first_seen"] > _ago(1.1)
    assert json.loads(sha256["raw_json"])["sha1_hash"] == f"{900:040x}"
    assert _found(conn, 950) == []  # The name is no sample.
    assert len(_found(conn, 901)) == 3 and _count(conn) == 3 * 99  # The next row is.


def test_a_file_that_ends_inside_a_file_name_is_cut(conn, abuse):
    body = BAZAAR_HEADER + "".join(bazaar_row(n, n) for n in range(40)) + _named(900, "a\nb")
    row = _poll(conn, abuse, _send(body[:body.rindex("\n", 0, -2) + 1].encode(), declared=0))
    assert (row["status"], row["error_message"]) == ("error", "MalwareBazaar export ends in the middle of a row")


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
    "cut in the last field of a row with a quote in its name": _send(
        bazaar_export()[:-2] + b"\r\n" + _named(950, 'a"b').encode()[:-5], declared=0),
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


# --- What only the API has ------------------------------------------------


def test_a_new_sample_is_found_by_its_tag(conn, abuse):
    abuse["api"] = _api(_sample(900, last_seen="2099-01-01 00:00:00"), _sample(901))
    row = _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1))))
    assert (row["status"], row["error_message"], row["records_added"]) == ("ok", None, 3 * 98)
    assert abuse["posts"] == [("/api/v1/", KEY, "query=get_recent&selector=100")]
    db.rebuild_fts(conn)
    found = {r["indicator"] for r in db.search_iocs_fts(conn, "GuLoader", source="malwarebazaar")}
    assert {f"{900:064x}", f"{900:032x}", f"{900:040x}", f"{901:064x}"} <= found


def test_the_api_adds_and_the_export_wins(conn, abuse):
    later = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat(timespec="seconds")
    for read in range(3):  # Two reads later the sample is not among the latest 100.
        abuse["api"] = _api(_sample(900, last_seen=later, imphash="f" * 32)) if read == 0 else _api()
        _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1))))
        for row in _found(conn, 900):
            assert (row["tags"], row["last_seen"]) == ("GuLoader", later)
            assert (row["malware_family"], row["threat_type"]) == ("Mozi", "exe")
            record = json.loads(row["raw_json"])
            assert (record["file_name"], record["signature"], record["file_type"]) == ("a, b.exe", "Mozi", "exe")
            assert (record["file_size"], record["tags"], record["imphash"]) == (77, ["GuLoader"], "f" * 32)
            assert record["mime_type"] == "application/x-dosexec"
    assert len(_found(conn, 900)) == 3


def test_an_empty_answer_of_the_api_removes_nothing(conn, abuse):
    abuse["api"] = _api(_sample(900, last_seen="2026-12-31 00:00:00"))
    _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1))))
    before = [(r["tags"], r["last_seen"], r["raw_json"]) for r in _found(conn, 900)]
    abuse["api"] = _api(_sample(900, last_seen=None, tags=None, signature=None, file_size=77, file_name=None))
    _poll(conn, abuse)
    after = [(r["tags"], r["last_seen"], r["raw_json"]) for r in _found(conn, 900)]
    assert [a[:2] for a in after] == [b[:2] for b in before]
    assert [json.loads(a[2]) for a in after] == [json.loads(b[2]) for b in before]


def test_the_api_completes_a_sample_whose_row_was_broken(conn, abuse):
    abuse["api"] = _api(_sample(900))
    for _ in range(2):
        _poll(conn, abuse, _send(bazaar_export(_named(900, 'a"b'))))
        abuse["api"] = _api()
        row = _found(conn, 900)[0]
        assert (row["malware_family"], row["threat_type"], json.loads(row["raw_json"])["file_name"]) == ("Other", "dll", "api.exe")


def test_two_samples_with_one_md5_are_not_mixed(conn, abuse):
    abuse["api"] = _api(_sample(901, md5_hash=f"{900:032x}"))
    _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1))))
    (row,) = db.lookup_indicator(conn, f"{900:032x}")
    assert json.loads(row["raw_json"])["sha256_hash"] == f"{900:064x}" and row["tags"] is None


API_FAILURES = {
    "refused": _send(b"", 403),
    "key refused": _send(b'{"query_status": "unknown_auth_key"}'),
    "server error": _send(b"", 500),
    "redirected": _redirect,
    "connection dropped": _drop,
    "a web page": _echo,
    "half a list": _api(_sample(900), "no sample"),
    "a sample that cannot be stored": _api(_sample(900), _sample(901, signature=["x"])),
    "no list": _send(b'{"query_status": "ok", "data": null}'),
}


@pytest.mark.parametrize("bad", ["", _bad(950)], ids=["ok", "partial"])
@pytest.mark.parametrize("answer", API_FAILURES.values(), ids=API_FAILURES)
def test_a_failure_of_the_api_is_only_logged(conn, abuse, caplog, answer, bad):
    abuse["api"] = answer
    row = _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1) + bad)))
    assert row["status"] == ("partial" if bad else "ok")
    assert row["error_message"] == ("Skipped 1 unreadable rows" if bad else None)
    assert row["last_success"] > _ago(0.1) and row["last_gap"] is None
    assert "no tags for the latest samples" in caplog.text and KEY not in caplog.text
    assert _found(conn, 900)[0]["tags"] is None and _count(conn) == 3 * 98
    assert all(post[1] == KEY and KEY not in post[0] + post[2] for post in abuse["posts"])


def test_a_key_that_is_no_header_is_not_in_the_log(conn, abuse, monkeypatch, caplog):
    monkeypatch.setattr(poller, "ABUSECH_API_KEY", KEY + "\n")
    _poll(conn, abuse, _send(bazaar_export()))
    assert KEY not in caplog.text and KEY not in "\n".join(conn.iterdump())


def test_an_api_that_takes_too_long_is_dropped(conn, abuse, monkeypatch, caplog):
    monkeypatch.setattr(poller, "BAZAAR_API_TIMEOUT", 0.2)
    abuse["api"] = lambda handler: time.sleep(1)
    assert _poll(conn, abuse, _send(bazaar_export()))["status"] == "ok"
    assert "TimeoutError" in caplog.text


def test_the_api_is_not_asked_after_a_failed_export(conn, abuse):
    assert _poll(conn, abuse, _send(b"", 403))["status"] == "error"
    assert abuse["posts"] == []


def test_a_sample_of_0_6_0_keeps_its_record_and_its_dates(conn, abuse):
    client = abusech.MalwareBazaarClient(KEY)
    abuse["api"] = _api(_sample(900, last_seen="2027-01-01 12:00:00"))

    async def read():
        try:
            return await client.get_recent()
        finally:
            await client.close()

    for ioc in asyncio.run(read()):  # What 0.6.0 did.
        db.upsert_ioc(conn, **ioc)
    conn.commit()
    abuse["api"] = _api()
    _poll(conn, abuse, _send(bazaar_export(bazaar_row(900, 1))))
    for row in _found(conn, 900):
        assert (row["last_seen"], row["tags"]) == ("2027-01-01T12:00:00+00:00", "GuLoader")
        assert json.loads(row["raw_json"])["file_size"] == 77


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
