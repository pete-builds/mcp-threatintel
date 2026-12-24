"""Feed syncs: a refusal is an error, a gap is retried, a lookup does not miss.

Drives the real poll functions with only the HTTP transport replaced.
"""

import asyncio
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from json import dumps, loads

import httpx
import pytest

from mcp_threatintel import db, poller, poller_health
from mcp_threatintel.clients import otx
from mcp_threatintel.clients.base import BaseClient
from mcp_threatintel.evidence import coverage
from mcp_threatintel.indicators import normalize_indicator

THREATFOX_ROWS = [
    {"ioc": "192.0.2.10:443", "ioc_type": "ip:port", "first_seen": "2026-12-01 00:00:00 UTC"},
    {"ioc": "[2001:db8::1]:443", "ioc_type": "ip:port", "first_seen": "2026-12-01 00:00:00 UTC"},
    {"ioc": "Evil.example", "ioc_type": "domain", "first_seen": "2026-12-01 00:00:00 UTC"},
    {"ioc": "https://evil.example/Path", "ioc_type": "url", "first_seen": "2026-12-01 00:00:00 UTC"},
]


@pytest.fixture()
def conn(tmp_path):
    c = db.init_db(str(tmp_path / "t.db"))
    yield c
    c.close()


def _reply(json, code=200):
    return lambda request: httpx.Response(code, content=dumps(json))


def _sync(conn, source):
    row = conn.execute("SELECT * FROM feed_sync WHERE source = ?", (source,)).fetchone()
    return dict(row)


# --- Lookups --------------------------------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        "192.0.2.10", "192.0.2.10:443", " 192[.]0[.]2[.]10 ",
        "2001:db8::1", "2001:DB8:0::1",
        "evil.example", "EVIL.example", "evil[.]example", "evil.example.",
        "hxxps://EVIL[.]example/Path",
    ],
)
def test_lookup_finds_every_spelling(conn, upstream, query):
    upstream["handler"] = _reply({"query_status": "ok", "data": THREATFOX_ROWS})
    asyncio.run(poller.poll_threatfox(conn))
    assert len(db.lookup_indicator(conn, query)) == 1


@pytest.mark.parametrize(
    "query", ["192.0.2.1", "192.0.2.100", "vil.example", "https://evil.example/path", ""]
)
def test_lookup_does_not_match_a_neighbour(conn, upstream, query):
    upstream["handler"] = _reply({"query_status": "ok", "data": THREATFOX_ROWS})
    asyncio.run(poller.poll_threatfox(conn))
    assert db.lookup_indicator(conn, query) == []


def test_every_threatfox_type_has_a_standard_name(conn, upstream):
    """The types seen in a live day of ThreatFox."""
    types = ["ip:port", "url", "domain", "sha256_hash", "md5_hash", "sha1_hash"]
    rows = [{"ioc": f"x{n}", "ioc_type": t, "first_seen": None} for n, t in enumerate(types)]
    upstream["handler"] = _reply({"query_status": "ok", "data": rows})
    asyncio.run(poller.poll_threatfox(conn))
    stored = {r[0] for r in conn.execute("SELECT type FROM iocs")}
    assert stored == {"ip", "url", "domain", "hash_sha256", "hash_md5", "hash_sha1"}


@pytest.mark.parametrize("host", ["evil.example", "EVIL[.]example"])
def test_a_host_lookup_finds_listed_urls_on_it(conn, host):
    urls = [
        "https://evil.example/Path", "http://evil.example:8080/x",
        "http://evil.example", "https://evil.example?x=1", "http://evil.example#x",
        "http://notevil.example/x", "http://evil.example.org/x", "http://a.example/evil.example/",
    ]
    for url in urls:
        db.upsert_ioc(
            conn, indicator=url, type="url", source="urlhaus", first_seen=None, last_seen=None,
            tags=None, confidence=None, malware_family=None, threat_type=None, raw_json="{}",
        )
    found, truncated = db.lookup_urls_on_host(conn, host)
    assert {r["indicator"] for r in found} == set(urls[:5]) and not truncated
    assert len(db.lookup_urls_on_host(conn, host, limit=1)[0]) == 1
    assert db.lookup_urls_on_host(conn, host, limit=1)[1] is True
    # A URL listing is not a listing of the host.
    assert db.lookup_indicator(conn, host) == []


def test_a_host_lookup_finds_urls_that_only_otx_lists(conn, upstream):
    pulse = {**_pulse(1), "indicators": [{"indicator": "http://evil.example/x", "type": "URL"}]}
    upstream["handler"] = _reply({"results": [pulse], "next": None})
    asyncio.run(poller.poll_otx(conn))
    (row,), _ = db.lookup_urls_on_host(conn, "evil.example")
    assert (row["source"], row["pulse_name"]) == ("otx", "p1")


def test_an_older_cache_is_normalised_once(tmp_path):
    path = str(tmp_path / "old.db")
    conn = db.init_db(path)
    conn.execute("PRAGMA user_version = 0")
    rows = [
        ("Old.example", "a", "2026-01-01T00:00:00+00:00", "2026-01-05T00:00:00+00:00"),
        ("old.example", "a", "2026-01-02T00:00:00+00:00", "2026-01-03T00:00:00+00:00"),
        ("OLD.example", "b", None, None),
        ("https://x.example/Path", "a", None, None),
    ]
    conn.executemany(
        "INSERT INTO iocs (indicator, type, source, first_seen, last_seen)"
        " VALUES (?, 'domain', ?, ?, ?)", rows,
    )
    conn.commit()
    conn.close()

    conn = db.init_db(path)
    db.migrate_cached_rows(conn)
    found = {r["source"]: r for r in db.lookup_indicator(conn, "OLD.example")}
    assert set(found) == {"a", "b"}
    assert conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0] == 3
    assert found["a"]["first_seen"].startswith("2026-01-01")
    assert found["a"]["last_seen"].startswith("2026-01-05")
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
    conn.close()


def test_opening_a_cache_does_not_convert_its_rows(tmp_path):
    """The server opens the cache before it opens its port.

    0.4.0 converted every row there, so a large cache failed its health check.
    """
    path = str(tmp_path / "old.db")
    conn = db.init_db(path)
    conn.execute(
        "INSERT INTO iocs (indicator, type, source, last_seen)"
        " VALUES ('OLD.example', 'domain', 'a', '2026-01-01 00:00:00 UTC')"
    )
    conn.commit()
    conn.close()
    conn = db.init_db(path)
    before = conn.execute("SELECT indicator, last_seen FROM iocs").fetchone()
    assert tuple(before) == ("OLD.example", "2026-01-01 00:00:00 UTC")
    db.migrate_cached_rows(conn)
    after = conn.execute("SELECT indicator, last_seen FROM iocs").fetchone()
    assert tuple(after) == ("old.example", "2026-01-01T00:00:00+00:00")
    conn.close()


def test_a_poll_cycle_converts_older_rows(tmp_path, upstream, monkeypatch):
    path = str(tmp_path / "old.db")
    monkeypatch.setattr(poller, "DB_PATH", path)
    conn = db.init_db(path)
    conn.execute("INSERT INTO iocs (indicator, type, source) VALUES ('OLD.example', 'domain', 'a')")
    conn.commit()
    upstream["handler"] = _reply({}, 503)
    monkeypatch.setattr(otx, "PAGE_ATTEMPTS", 1)
    asyncio.run(poller.poll_all())
    assert len(db.lookup_indicator(conn, "old.example")) == 1
    conn.close()


def test_ip_lookup_uses_the_index(conn):
    plan = conn.execute(
        "EXPLAIN QUERY PLAN SELECT * FROM iocs WHERE indicator >= '192.0.2.1:' AND indicator < '192.0.2.1;'"
    ).fetchone()["detail"]
    assert "USING INDEX" in plan


def test_normalize_is_idempotent():
    for row in THREATFOX_ROWS:
        once = normalize_indicator(row["ioc"])
        assert normalize_indicator(once) == once


# --- Refusals -------------------------------------------------------------


@pytest.mark.parametrize(
    "poll,source",
    [
        (poller.poll_urlhaus, "urlhaus"),
        (poller.poll_malwarebazaar, "malwarebazaar"),
        (poller.poll_threatfox, "threatfox"),
        (poller.poll_feodo, "feodo"),
        (poller.poll_cisa_kev, "cisa_kev"),
        (poller.poll_otx, "otx"),
    ],
)
@pytest.mark.parametrize(
    "body,code",
    [({"query_status": "unknown_auth_key"}, 200), ({}, 200), ({}, 503)],
)
def test_a_refusal_is_an_error_and_not_a_sync(conn, upstream, poll, source, body, code):
    upstream["handler"] = _reply(body, code)
    asyncio.run(poll(conn))
    row = _sync(conn, source)
    assert row["status"] == "error" and row["error_message"]
    assert row["last_success"] is None


@pytest.mark.parametrize("gap,days", [(None, 7), (0, 1), (3, 4), (30, 7)])
def test_threatfox_covers_the_days_an_outage_missed(conn, upstream, gap, days):
    upstream["handler"] = _reply({"query_status": "no_result"})
    if gap is not None:
        started = (datetime.now(timezone.utc) - timedelta(days=gap)).isoformat()
        db.update_feed_sync(conn, "threatfox", 0, started=started)
    asyncio.run(poller.poll_threatfox(conn))
    assert loads(upstream["requests"][0].content)["days"] == days


def _urlhaus(count, newest_age_minutes, spacing_minutes):
    now = datetime.now(timezone.utc)
    return _reply({"query_status": "ok", "urls": [
        {"id": n, "url": f"http://h{n}.example/", "date_added":
         (now - timedelta(minutes=newest_age_minutes + n * spacing_minutes)).strftime("%Y-%m-%d %H:%M:%S UTC")}
        for n in range(count)
    ]})


def _bazaar(count, spacing_minutes):
    now = datetime.now(timezone.utc)
    return _reply({"query_status": "ok", "data": [
        {"sha256_hash": f"{n:064x}", "md5_hash": f"{n:032x}", "sha1_hash": f"{n:040x}",
         "first_seen": (now - timedelta(minutes=n * spacing_minutes)).strftime("%Y-%m-%d %H:%M:%S")}
        for n in range(count)
    ]})


@pytest.mark.parametrize(
    "poll,source,window,missed",
    [
        (poller.poll_urlhaus, "urlhaus", _urlhaus(1000, 1, 0.01), True),
        (poller.poll_urlhaus, "urlhaus", _urlhaus(1000, 1, 1), False),  # Reaches back past the last sync.
        (poller.poll_urlhaus, "urlhaus", _urlhaus(999, 1, 0.01), False),  # Not full.
        (poller.poll_malwarebazaar, "malwarebazaar", _bazaar(100, 0.1), True),
        (poller.poll_malwarebazaar, "malwarebazaar", _bazaar(34, 0.1), False),  # 102 rows, 34 records.
    ],
)
def test_a_full_window_that_missed_records_is_partial(conn, upstream, poll, source, window, missed):
    upstream["handler"] = window
    asyncio.run(poll(conn))
    assert _sync(conn, source)["status"] == "ok"  # The first sync has nothing to compare with.
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    db.update_feed_sync(conn, source, 0, started=hour_ago)
    asyncio.run(poll(conn))
    row = _sync(conn, source)
    assert (row["status"], bool(row["last_gap"])) == (("partial", True) if missed else ("ok", False))
    assert row["last_success"] > hour_ago


@pytest.mark.parametrize(
    "poll,source,days,missed",
    [
        (poller.poll_threatfox, "threatfox", 3, False), (poller.poll_threatfox, "threatfox", 30, True),
        (poller.poll_urlhaus, "urlhaus", 2, False), (poller.poll_urlhaus, "urlhaus", 4, True),
    ],
)
def test_an_outage_longer_than_the_feed_covers_is_a_gap(conn, upstream, poll, source, days, missed):
    upstream["handler"] = _reply({"query_status": "no_result"})
    db.update_feed_sync(conn, source, 0, started=(datetime.now(timezone.utc) - timedelta(days=days)).isoformat())
    asyncio.run(poll(conn))
    assert bool(_sync(conn, source)["last_gap"]) is missed


@pytest.mark.parametrize("age,state", [(1, "partial"), (31, "current")])
def test_a_gap_outlives_the_next_good_sync(conn, age, state):
    db.update_feed_sync(conn, "urlhaus", 1, gap=True)
    db.update_feed_sync(conn, "urlhaus", 1)  # A good sync does not bring the records back.
    then = (datetime.now(timezone.utc) - timedelta(days=age)).isoformat()
    conn.execute("UPDATE feed_sync SET last_gap = ? WHERE last_gap IS NOT NULL", (then,))
    feeds = {f["source"]: f for f in db.get_feed_status(conn)}
    assert coverage(["urlhaus"], feeds, datetime.now(timezone.utc))[0]["state"] == state


def test_calls_that_arrive_together_still_take_turns():
    async def run():
        client = BaseClient("https://example.com", rate_limit=0.05)
        start = time.monotonic()
        await asyncio.gather(*(client._rate_limit() for _ in range(4)))
        await client.close()
        return time.monotonic() - start

    assert asyncio.run(run()) >= 0.15


@pytest.mark.parametrize("hours,source,code", [(1, "otx", 0), (25, "otx", 1), (1, "search_index", 1), (None, "", 1)])
def test_poller_health(tmp_path, monkeypatch, capsys, hours, source, code):
    path = str(tmp_path / "h.db")
    monkeypatch.setenv("DB_PATH", path)
    assert poller_health.main() == 1  # No cache yet.
    c = db.init_db(path)
    if hours:
        db.update_feed_sync(c, source, 0, started=(datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat())
    c.close()
    assert poller_health.main() == code


def test_no_results_is_a_good_sync(conn, upstream):
    upstream["handler"] = _reply({"query_status": "no_result"})
    asyncio.run(poller.poll_threatfox(conn))
    assert _sync(conn, "threatfox")["status"] == "ok"


# --- OTX cursor and pages -------------------------------------------------


def _pulse(n):
    return {
        "id": str(n), "name": f"p{n}",
        "indicators": [{"indicator": f"p{n}.example", "type": "domain"}],
    }


def test_otx_retries_the_window_a_failure_left(conn, upstream):
    good = _reply({"results": [], "next": None})
    upstream["handler"] = good
    asyncio.run(poller.poll_otx(conn))
    first = _sync(conn, "otx")["last_success"]

    upstream["handler"] = _reply({}, 500)
    asyncio.run(poller.poll_otx(conn))
    assert _sync(conn, "otx")["last_success"] == first

    upstream["handler"] = good
    asyncio.run(poller.poll_otx(conn))
    assert upstream["requests"][-1].url.params["modified_since"] == first
    assert _sync(conn, "otx")["last_success"] > first


def test_otx_reads_every_page_without_following_the_next_url(conn, upstream):
    def handler(request):
        page = int(request.url.params["page"])
        more = "https://attacker.example/?page=2" if page < 3 else None
        return httpx.Response(200, json={"results": [_pulse(page)], "next": more})

    upstream["handler"] = handler
    asyncio.run(poller.poll_otx(conn))
    assert {r.url.host for r in upstream["requests"]} == {"otx.alienvault.com"}
    assert len(db.lookup_indicator_in_pulses(conn, "P3.example")) == 1
    row = _sync(conn, "otx")
    assert (row["status"], row["records_total"]) == ("ok", 3)


def _paged(total, fail_on=()):
    """An OTX with ``total`` one-pulse pages; pages in ``fail_on`` answer 503."""

    def handler(request):
        page = int(request.url.params["page"])
        if page in fail_on:
            return httpx.Response(503)
        if page > total:
            return httpx.Response(404)
        return httpx.Response(200, json={"results": [_pulse(page)], "next": page < total or None})

    return handler


def _pages(upstream):
    return [int(r.url.params["page"]) for r in upstream["requests"]]


def test_otx_continues_a_long_read_across_polls(conn, upstream, monkeypatch):
    monkeypatch.setattr(poller, "OTX_PAGES_PER_POLL", 2)
    upstream["handler"] = _paged(5)
    seen = []
    for _ in range(3):
        asyncio.run(poller.poll_otx(conn))
        row = _sync(conn, "otx")
        seen.append((row["status"], bool(row["last_success"])))
    assert seen == [("partial", False), ("partial", False), ("ok", True)]
    assert _pages(upstream) == [1, 2, 3, 4, 5]
    assert row["records_total"] == 5
    # The next read starts over, from when the long one began.
    asyncio.run(poller.poll_otx(conn))
    last = upstream["requests"][4 + 1].url.params
    assert (last["page"], last["modified_since"]) == ("1", row["last_success"])


def test_otx_keeps_the_pages_read_before_a_failure(conn, upstream):
    upstream["handler"] = _paged(4, fail_on={3})
    asyncio.run(poller.poll_otx(conn))
    row = _sync(conn, "otx")
    assert (row["status"], row["records_total"], row["last_success"]) == ("error", 2, None)
    assert _pages(upstream) == [1, 2, 3, 3, 3]  # Retried before giving up.

    upstream["requests"].clear()
    upstream["handler"] = _paged(4)
    asyncio.run(poller.poll_otx(conn))
    assert _pages(upstream) == [3, 4]
    assert _sync(conn, "otx")["status"] == "ok"


def test_otx_recovers_when_the_list_shrinks_below_the_resume_point(conn, upstream):
    upstream["handler"] = _paged(4, fail_on={3})
    asyncio.run(poller.poll_otx(conn))
    upstream["handler"] = _paged(1)
    asyncio.run(poller.poll_otx(conn))
    asyncio.run(poller.poll_otx(conn))
    assert _sync(conn, "otx")["status"] == "ok"


def test_a_page_that_always_fails_does_not_hide_new_pulses(conn, upstream):
    upstream["handler"] = _paged(4, fail_on={3})
    for _ in range(3):
        upstream["requests"].clear()
        asyncio.run(poller.poll_otx(conn))
        assert _sync(conn, "otx")["status"] == "error"
        assert _sync(conn, "otx")["last_success"] is None
    # Poll 1 stopped at page 3, poll 2 failed there again, poll 3 starts over.
    assert _pages(upstream)[:2] == [1, 2]


def test_otx_pulse_revisions_reach_the_cache(conn, upstream):
    upstream["handler"] = _reply({"results": [_pulse(1)], "next": None})
    asyncio.run(poller.poll_otx(conn))
    revised = {
        **_pulse(1), "adversary": "APT-SYNTHETIC", "attack_ids": [{"id": "T1059"}],
        "indicators": [{"indicator": "kept.example", "type": "domain"}],
    }
    upstream["handler"] = _reply({"results": [revised], "next": None})
    asyncio.run(poller.poll_otx(conn))
    row = conn.execute("SELECT adversary, attack_ids FROM pulses").fetchone()
    assert tuple(row) == ("APT-SYNTHETIC", '["T1059"]')
    # A withdrawn indicator is no longer listed.
    assert db.lookup_indicator_in_pulses(conn, "p1.example") == []
    assert len(db.lookup_indicator_in_pulses(conn, "kept.example")) == 1


def test_otx_attack_ids_in_the_shape_the_feed_sends(conn, upstream):
    """The subscribed feed sends plain strings. Field types copied from a live reply."""
    pulse = {
        **_pulse(1), "description": "", "author_name": "x", "revision": 1, "public": 1,
        "tlp": "white", "adversary": None, "tags": ["a"], "references": ["b"],
        "targeted_countries": [], "malware_families": ["c"], "industries": [],
        "extract_source": [], "more_indicators": False, "attack_ids": ["T1543", "T1133"],
    }
    upstream["handler"] = _reply({"results": [pulse], "next": None})
    asyncio.run(poller.poll_otx(conn))
    assert _sync(conn, "otx")["status"] == "ok"
    assert conn.execute("SELECT attack_ids FROM pulses").fetchone()[0] == '["T1543", "T1133"]'


def test_an_upgrade_reads_skipped_otx_pulses_again(conn, upstream):
    upstream["handler"] = _reply({"results": [], "next": None})
    asyncio.run(poller.poll_otx(conn))
    conn.execute("INSERT INTO iocs (indicator, type, source) VALUES ('x', 'sha1_hash', 'threatfox')")
    conn.execute("PRAGMA user_version = 1")
    db.migrate_cached_rows(conn)
    assert db.get_last_success(conn, "otx") == ""
    assert db.lookup_indicator(conn, "x")[0]["type"] == "hash_sha1"
    # Only once.
    asyncio.run(poller.poll_otx(conn))
    db.migrate_cached_rows(conn)
    assert db.get_last_success(conn, "otx")


def test_a_mostly_unreadable_read_is_an_error_but_reads_every_page(conn, upstream):
    def handler(request):
        page = int(request.url.params["page"])
        bad = [{"renamed": n} for n in range(20)] if page == 1 else []
        return httpx.Response(200, json={"results": [*bad, _pulse(page)], "next": page < 3 or None})

    upstream["handler"] = handler
    for _ in range(2):
        upstream["requests"].clear()
        asyncio.run(poller.poll_otx(conn))
        row = _sync(conn, "otx")
        assert (row["status"], row["last_success"], row["records_total"]) == ("error", None, 3)
        assert "3 of 23" in row["error_message"]
        assert _pages(upstream) == [1, 2, 3]


def test_a_changed_otx_format_is_an_error_and_moves_no_cursor(conn, upstream):
    upstream["handler"] = _reply({"results": [{"renamed": n} for n in range(50)], "next": None})
    asyncio.run(poller.poll_otx(conn))
    row = _sync(conn, "otx")
    assert (row["status"], row["last_success"]) == ("error", None)


def test_one_malformed_pulse_does_not_block_the_feed(conn, upstream):
    bad = [{**_pulse(1), "name": None}, {"name": "no id"}, "not a pulse", {**_pulse(4), "adversary": ["x"]},
           {**_pulse(5), "indicators": [{"indicator": "\ud83d", "type": "domain"}]}]
    odd = {**_pulse(2), "attack_ids": None, "indicators": None}
    upstream["handler"] = _reply({"results": [*bad, odd, _pulse(3)], "next": None})
    asyncio.run(poller.poll_otx(conn))
    row = _sync(conn, "otx")
    assert (row["status"], row["records_total"]) == ("partial", 2)
    assert "5 malformed" in row["error_message"] and row["last_success"]


# --- KEV ------------------------------------------------------------------


def _kev(*cves, ransomware="Unknown"):
    return _reply(
        {"vulnerabilities": [{"cveID": c, "knownRansomwareCampaignUse": ransomware} for c in cves]}
    )


def test_kev_revisions_and_withdrawals_reach_the_cache(conn, upstream):
    upstream["handler"] = _kev("CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003")
    asyncio.run(poller.poll_cisa_kev(conn))
    upstream["handler"] = _kev("CVE-2099-0001", "CVE-2099-0002", ransomware="Known")
    asyncio.run(poller.poll_cisa_kev(conn))
    assert db.lookup_cve(conn, "CVE-2099-0001")["known_ransomware"] == "Known"
    assert db.lookup_cve(conn, "CVE-2099-0003") is None
    assert _sync(conn, "cisa_kev")["records_total"] == 2


def test_a_collapsed_kev_catalog_removes_nothing(conn, upstream):
    upstream["handler"] = _kev(*(f"CVE-2099-000{n}" for n in range(5)))
    asyncio.run(poller.poll_cisa_kev(conn))
    upstream["handler"] = _kev("CVE-2099-0000")
    asyncio.run(poller.poll_cisa_kev(conn))
    assert _sync(conn, "cisa_kev")["status"] == "error"
    assert db.lookup_cve(conn, "CVE-2099-0004")


# --- Migration ------------------------------------------------------------


def test_an_older_cache_keeps_its_good_syncs_only(tmp_path):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.executescript(
        """CREATE TABLE feed_sync (source TEXT PRIMARY KEY, last_sync TEXT NOT NULL,
             records_added INTEGER, records_total INTEGER, status TEXT, error_message TEXT);
           INSERT INTO feed_sync VALUES ('otx', '2026-12-01', 0, 0, 'ok', NULL);
           INSERT INTO feed_sync VALUES ('urlhaus', '2026-12-03', 0, 0, 'ok', NULL);
           INSERT INTO feed_sync VALUES ('feodo', '2026-12-02', 0, 0, 'error', 'x');"""
    )
    old.close()
    for _ in range(2):  # Idempotent.
        conn = db.init_db(path)
        assert db.get_last_success(conn, "urlhaus") == "2026-12-03"
        # The old OTX cursor skipped pages, so it is not trusted.
        assert db.get_last_success(conn, "otx") == ""
        assert db.get_last_success(conn, "feodo") == ""
        conn.close()
