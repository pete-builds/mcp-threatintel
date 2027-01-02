"""The labelled evaluation set, and the promises that hold for every answer.

Each case goes through the real poll functions and the real lookup; only the
HTTP transport is replaced. A pass says the rules do what the contract says on
these synthetic cases. It says nothing about accuracy on real threats.
"""

import asyncio
import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from conftest import bazaar_export, bazaar_row, urlhaus_export, urlhaus_row

from mcp_threatintel import db, poller, server
from mcp_threatintel import evidence as ev
from mcp_threatintel.clients import otx
from mcp_threatintel.lookup import find_evidence, look_up_indicator

CASES = json.loads((Path(__file__).parent / "fixtures" / "evaluation.json").read_text())["cases"]
NOW = datetime.now(timezone.utc)
HOSTS = {
    "urlhaus-api.abuse.ch": "urlhaus", "mb-api.abuse.ch": "malwarebazaar",
    "threatfox-api.abuse.ch": "threatfox", "feodotracker.abuse.ch": "feodo",
    "otx.alienvault.com": "otx",
}
POLLS = {name: getattr(poller, f"poll_{name}") for name in HOSTS.values()}


@pytest.fixture()
def conn(tmp_path):
    c = db.init_db(str(tmp_path / "t.db"))
    db.migrate_cached_rows(c)
    yield c
    c.close()


def _dated(record: dict, n: int, *fields: str) -> dict:
    record = {"id": str(n), **record}
    age = record.pop("age_days", None)
    when = None if age is None else (NOW - timedelta(days=age, minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    return {**record, **dict.fromkeys(fields, when)}


def _load(conn, upstream, monkeypatch, case):
    """Fill the cache by polling synthetic feeds."""
    monkeypatch.setattr(otx, "PAGE_ATTEMPTS", 1)
    bodies = {
        "threatfox": lambda r: {"query_status": "ok", "data": r},
        "feodo": lambda r: r,
        "otx": lambda r: {"results": r, "next": None},
    }
    dates = {"otx": ["created", "modified"]}

    def handler(request):
        source = HOSTS[request.url.host]
        if source in case.get("failed", []):
            return httpx.Response(503)
        if source == "urlhaus":
            listed = [urlhaus_row(900 + n, r["url"], r["age_days"]) for n, r in enumerate(case.get(source, []))]
            return httpx.Response(200, content=urlhaus_export("".join(listed)))
        if source == "malwarebazaar":
            listed = [bazaar_row(900 + n, r["age_days"] * 24, r["sha256_hash"]) for n, r in enumerate(case.get(source, []))]
            return httpx.Response(200, content=bazaar_export("".join(listed)))
        records = [
            _dated(r, n, *dates.get(source, ["first_seen"]))
            for n, r in enumerate(case.get(source, []), 1)
        ]
        if source == "otx":
            for r in records:
                r["modified"] = r["modified"].replace(" ", "T") + ".123000"
        return httpx.Response(200, json=bodies[source](records))

    upstream["handler"] = handler
    for source, poll in POLLS.items():
        if source in case.get("not_configured", []):
            monkeypatch.delenv("OTX_API_KEY")
        asyncio.run(poll(conn))
    for source in case.get("old_sync", []):
        old = (NOW - timedelta(hours=25)).isoformat()
        conn.execute("UPDATE feed_sync SET last_success = ? WHERE source = ?", (old, source))
    conn.commit()


def _trusted(value, key=""):
    """Every string outside ``untrusted_text`` and the caller's own query."""
    if key in ("untrusted_text", "query"):
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _trusted(v, k)
    elif isinstance(value, list):
        for v in value:
            yield from _trusted(v)
    elif isinstance(value, str):
        yield value


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_case(conn, upstream, monkeypatch, case):
    _load(conn, upstream, monkeypatch, case)
    out = look_up_indicator(conn, case["query"], datetime.now(timezone.utc))

    assert out["status"] == case["status"], out["reasons"]
    assert sorted({o["source"] for o in out["observations"]}) == case["sources"]
    assert out["reasons"]
    reasons = "\n".join(out["reasons"])
    assert case.get("reason", "") in reasons
    assert "no_reason" not in case or case["no_reason"] not in reasons

    # Feed text stays in its box, and arrives without invisible characters.
    assert not [s for s in _trusted(out) if "CANARY" in s or "instructions" in s.lower()]
    if case["label"] == "injected":
        assert "CANARY" in json.dumps(out) or "forged" in case["name"]
    assert not {"\u202e", "\u0007", "\n"} & set("".join(_strings(out)))

    # Every finding can be traced back to its record.
    for o in out["observations"] + out.get("related", []):
        found = find_evidence(conn, o["evidence_id"], datetime.now(timezone.utc))
        assert found["status"] == "found"
        assert found["observations"][0]["source"] == o["source"]
        assert found["observations"][0]["untrusted_text"]["record"]
        assert not [s for s in _trusted(found) if "CANARY" in s]


def _strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from (k, *_strings(v))
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, str):
        yield value


def test_the_set_covers_every_status_and_label():
    """Guards the guard: a case file that lost a kind of case would still pass."""
    assert {c["status"] for c in CASES} == {
        "confirmed_malicious", "listed", "stale", "no_known_match",
        "insufficient_evidence", "provider_unavailable", "query_failed",
    }
    counts = Counter(c["label"] for c in CASES)
    assert set(counts) == {"known", "unknown", "stale", "conflicting", "injected", "invalid"}
    assert min(counts.values()) >= 3


def test_the_same_cache_query_and_clock_give_the_same_bytes(conn, upstream, monkeypatch, tmp_path):
    case = next(c for c in CASES if c["name"] == "sources name different families")
    _load(conn, upstream, monkeypatch, case)
    now = datetime.now(timezone.utc)
    first = json.dumps(look_up_indicator(conn, case["query"], now))
    assert json.dumps(look_up_indicator(conn, case["query"], now)) == first

    # An evidence id survives a rebuilt cache.
    other = db.init_db(str(tmp_path / "other.db"))
    _load(other, upstream, monkeypatch, case)
    again = look_up_indicator(other, case["query"], now)
    ids = [o["evidence_id"] for o in json.loads(first)["observations"]]
    assert [o["evidence_id"] for o in again["observations"]] == ids and len(set(ids)) == 2
    other.close()


def test_an_older_cache_gets_evidence_ids_and_json_records(tmp_path):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.executescript(
        """CREATE TABLE iocs (id INTEGER PRIMARY KEY AUTOINCREMENT, indicator TEXT NOT NULL,
             type TEXT NOT NULL, source TEXT NOT NULL, first_seen TEXT, last_seen TEXT, tags TEXT,
             confidence INTEGER, malware_family TEXT, threat_type TEXT, raw_json TEXT,
             created_at TEXT DEFAULT (datetime('now')), UNIQUE(indicator, source));
           CREATE TABLE pulses (pulse_id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT,
             author TEXT, created TEXT, modified TEXT, tags TEXT, tlp TEXT, references_list TEXT,
             adversary TEXT, targeted_countries TEXT, malware_families TEXT, attack_ids TEXT,
             raw_json TEXT, created_at TEXT DEFAULT (datetime('now')));
           CREATE TABLE pulse_indicators (id INTEGER PRIMARY KEY AUTOINCREMENT, pulse_id TEXT NOT NULL,
             indicator TEXT NOT NULL, type TEXT NOT NULL, UNIQUE(pulse_id, indicator));
           INSERT INTO pulses (pulse_id, name, raw_json) VALUES ('7', 'p', '{"id": "7"}');
           INSERT INTO pulse_indicators (pulse_id, indicator, type) VALUES ('7', 'EVIL.example', 'domain');
           PRAGMA user_version = 2;"""
    )
    record = {"id": "41", "ioc": "evil.example", "last_seen": None, "is_compromised": True}
    old.execute(
        "INSERT INTO iocs (indicator, type, source, raw_json) VALUES ('evil.example', 'domain', 'threatfox', ?)",
        (str(record),),
    )
    old.execute("INSERT INTO iocs (indicator, type, source, raw_json) VALUES ('b.example', 'domain', 'threatfox', 'not a record')")
    old.commit()
    old.close()

    # The server opens it first and must already answer.
    conn = db.init_db(path)
    out = look_up_indicator(conn, "evil.example", NOW)
    assert out["status"] == "listed"
    early = find_evidence(conn, "threatfox:0123456789abcdef", NOW)
    assert (early["status"], "indexing" in early["reasons"][0]) == ("query_failed", True)

    db.migrate_cached_rows(conn)
    out = look_up_indicator(conn, "evil.example", NOW)
    assert {o["source"] for o in out["observations"]} == {"threatfox", "otx"}
    for o in out["observations"]:
        assert find_evidence(conn, o["evidence_id"], NOW)["status"] == "found"
    assert json.loads(conn.execute("SELECT raw_json FROM iocs WHERE id = 1").fetchone()[0]) == record
    assert conn.execute("SELECT COUNT(*) FROM iocs WHERE evidence_id IS NULL").fetchone()[0] == 0
    # The record's own id gives the id a new poll would give.
    assert out["observations"][0]["evidence_id"] in {
        ev.make_evidence_id("threatfox", "evil.example", "41"), ev.make_evidence_id("otx", "evil.example", "7"),
    }
    conn.close()


def test_rows_written_by_an_older_version_after_a_rollback(conn, upstream, monkeypatch):
    case = {"threatfox": [{"ioc": "evil.example", "ioc_type": "domain", "age_days": 1}]}
    _load(conn, upstream, monkeypatch, case)
    old = str({"id": "42", "last_seen": None})
    # 0.4.2 adds a row, changes one in place, and knows no evidence ids.
    conn.execute("UPDATE iocs SET raw_json = ?", (old,))
    conn.execute(
        "INSERT INTO iocs (indicator, type, source, raw_json) VALUES ('new.example', 'domain', 'threatfox', ?)", (old,)
    )
    conn.commit()
    db.migrate_cached_rows(conn)
    for name in ("evil.example", "new.example"):
        (o,) = look_up_indicator(conn, name, NOW)["observations"]
        assert o["reference"] == "https://threatfox.abuse.ch/ioc/42/"
        assert find_evidence(conn, o["evidence_id"], NOW)["status"] == "found"


def test_finding_rows_without_an_id_uses_the_index(conn):
    plan = conn.execute(
        "EXPLAIN QUERY PLAN SELECT id FROM iocs WHERE id > 0 AND evidence_id IS NULL ORDER BY id LIMIT 5"
    ).fetchone()["detail"]
    assert "idx_iocs_evidence" in plan


@pytest.mark.parametrize("bad", ["", "threatfox", "threatfox:XYZ", "threatfox:0123456789abcdef' OR 1=1"])
def test_a_malformed_evidence_id_is_refused(conn, bad):
    assert find_evidence(conn, bad, NOW)["status"] == "query_failed"


def test_an_unknown_evidence_id_is_not_in_the_cache(conn):
    assert find_evidence(conn, "threatfox:0123456789abcdef", NOW)["status"] == "not_in_cache"


def test_an_unreadable_cache_is_a_failure(monkeypatch, tmp_path):
    broken = tmp_path / "broken.db"
    broken.write_bytes(b"not a database" * 100)
    monkeypatch.setattr(server, "DB_PATH", str(broken))
    for tool, value in ((server.lookup_ioc, "evil.example"), (server.get_evidence, "otx:0123456789abcdef")):
        out = json.loads(asyncio.run(getattr(tool, "fn", tool)(value)))
        assert (out["schema"], out["status"], out["observations"]) == (ev.SCHEMA, "query_failed", [])


def test_a_hostile_record_is_bounded():
    deep = current = {}
    for _ in range(50):
        current["x"] = current = {}
    record = {"long": "a" * 5000, "list": ["b"] * 500, "deep": deep, "\u202ekey": "\u200bv\x00"}
    out = ev.clean_record(record)
    assert len(json.dumps(out)) < 3000
    assert out["key"] == "v"


@pytest.mark.parametrize("url,same", [("http://evil.example", "http://evil.example/"), ("http://evil.example/", "http://evil.example")])
def test_a_bare_url_matches_with_or_without_its_slash(conn, upstream, monkeypatch, url, same):
    _load(conn, upstream, monkeypatch, {"urlhaus": [{"url": url, "age_days": 1}]})
    assert look_up_indicator(conn, same, datetime.now(timezone.utc))["status"] == "listed"
