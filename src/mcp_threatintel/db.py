"""SQLite database layer for threat intelligence cache.

Handles schema initialization, WAL mode, and provides upsert/query helpers
for IOCs, OTX pulses, CISA vulnerabilities, and feed sync tracking.
"""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from mcp_threatintel.evidence import feed_record_id, make_evidence_id, parse_record
from mcp_threatintel.indicators import ip_port_prefix, normalize_indicator, spellings, url_ranges


def _configure(conn: sqlite3.Connection) -> None:
    """Apply the standard per-connection configuration (WAL, busy_timeout, rows)."""
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")


def init_db(path: str) -> sqlite3.Connection:
    """Open a connection, ensure the schema exists, and return the connection.

    Used by the poller, which owns a single connection for the lifetime of one
    poll cycle (single-threaded). The MCP server should call this once at
    startup to create the schema, then use :func:`connect` per request rather
    than sharing this connection across threads.
    """
    conn = sqlite3.connect(path)
    _configure(conn)
    conn.executescript(SCHEMA)
    migrate_feed_sync(conn)
    # Adding a column does not read the rows. Filling it does: the poller's job.
    _add_columns(conn, "iocs", "evidence_id TEXT", "retrieved_at TEXT")
    _add_columns(conn, "pulses", "retrieved_at TEXT")
    _add_columns(conn, "feed_sync", "last_gap TEXT", "last_request TEXT", "last_read TEXT")
    _add_columns(conn, "pulse_indicators", "evidence_id TEXT")
    conn.commit()
    return conn


def _add_columns(conn: sqlite3.Connection, table: str, *columns: str) -> None:
    """Add the columns that a cache from an older version lacks."""
    present = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    for column in columns:
        if column.split()[0] in present:
            continue
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
        except sqlite3.OperationalError as exc:
            # The server and the poller start together and share this file.
            if "duplicate column" not in str(exc):
                raise


#: The ``user_version`` from which every row can be found by its evidence id.
EVIDENCE_INDEXED = 3


def migrate_cached_rows(conn: sqlite3.Connection) -> None:
    """Bring rows cached by older versions up to date, once per cache.

    Reads every row and can take minutes on a large cache. So the poller runs
    it and the server does not: the server must open its port at once, and a
    health check that times out would roll the upgrade back.
    ``PRAGMA user_version`` marks each step done. An interrupted run continues.
    """
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version < 1:
        migrate_ioc_timestamps(conn)
        migrate_indicators(conn)
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    if version < 2:
        conn.execute("UPDATE iocs SET type = 'hash_sha1' WHERE type = 'sha1_hash'")
        # Up to 0.4.1 most OTX pulses could not be read. Read them all again.
        conn.execute(
            "UPDATE feed_sync SET last_success = NULL, resume_page = NULL,"
            " window_start = NULL WHERE source = 'otx'"
        )
        conn.execute("PRAGMA user_version = 2")
        conn.commit()
    # Every time: an older version, run again after a rollback, adds rows with no id.
    index_evidence(conn)
    if version < EVIDENCE_INDEXED:
        conn.execute(f"PRAGMA user_version = {EVIDENCE_INDEXED}")
        conn.commit()
    if version < 4:
        # Up to 0.5.0 URLhaus was read 1,000 records at a time, with gaps. The
        # export brings those back, so forget the gap and wait for a whole read.
        conn.execute("DELETE FROM feed_sync WHERE source = 'urlhaus'")
        conn.execute("PRAGMA user_version = 4")
        conn.commit()


@contextmanager
def connect(path: str):
    """Open a short-lived, per-call SQLite connection as a context manager.

    Each MCP tool call opens its own connection and closes it on exit, so no
    sqlite3 connection is ever shared across threads (sqlite3 connections are
    not thread-safe by default, and FastMCP may dispatch tool calls on a
    threadpool). WAL mode and busy_timeout are reapplied per connection.

    Assumes the schema already exists (call :func:`init_db` once at startup).

    Example:
        with connect("/data/threatintel.db") as conn:
            rows = lookup_indicator(conn, "1.2.3.4")
    """
    conn = sqlite3.connect(path)
    _configure(conn)
    try:
        yield conn
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator TEXT NOT NULL,
    type TEXT NOT NULL,
    source TEXT NOT NULL,
    first_seen TEXT,
    last_seen TEXT,
    tags TEXT,
    confidence INTEGER,
    malware_family TEXT,
    threat_type TEXT,
    raw_json TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    evidence_id TEXT,
    retrieved_at TEXT,
    UNIQUE(indicator, source)
);

CREATE INDEX IF NOT EXISTS idx_iocs_indicator ON iocs(indicator);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);
CREATE INDEX IF NOT EXISTS idx_iocs_last_seen ON iocs(last_seen);

CREATE VIRTUAL TABLE IF NOT EXISTS iocs_fts USING fts5(
    indicator, tags, malware_family, threat_type,
    content=iocs, content_rowid=id
);

CREATE TABLE IF NOT EXISTS pulses (
    pulse_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    author TEXT,
    created TEXT,
    modified TEXT,
    tags TEXT,
    tlp TEXT,
    references_list TEXT,
    adversary TEXT,
    targeted_countries TEXT,
    malware_families TEXT,
    attack_ids TEXT,
    raw_json TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    retrieved_at TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS pulses_fts USING fts5(
    name, description, tags, adversary, malware_families,
    content=pulses, content_rowid=rowid
);

CREATE TABLE IF NOT EXISTS pulse_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pulse_id TEXT NOT NULL REFERENCES pulses(pulse_id),
    indicator TEXT NOT NULL,
    type TEXT NOT NULL,
    evidence_id TEXT,
    UNIQUE(pulse_id, indicator)
);

CREATE INDEX IF NOT EXISTS idx_pulse_ind_indicator ON pulse_indicators(indicator);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    vulnerability_name TEXT,
    description TEXT,
    date_added TEXT,
    due_date TEXT,
    known_ransomware TEXT,
    notes TEXT,
    raw_json TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE VIRTUAL TABLE IF NOT EXISTS vulns_fts USING fts5(
    cve_id, vendor, product, vulnerability_name, description,
    content=vulnerabilities, content_rowid=rowid
);

CREATE TABLE IF NOT EXISTS feed_sync (
    source TEXT PRIMARY KEY,
    last_sync TEXT NOT NULL,
    records_added INTEGER DEFAULT 0,
    records_total INTEGER DEFAULT 0,
    status TEXT DEFAULT 'ok',
    error_message TEXT,
    last_success TEXT,
    resume_page INTEGER,
    window_start TEXT,
    last_gap TEXT,
    last_request TEXT,
    last_read TEXT
);
"""


# --- Upsert helpers (used by poller) ---


def upsert_ioc(conn: sqlite3.Connection, **kwargs) -> bool:
    """Insert or update an IOC. Returns True if a new row was inserted.

    ``first_seen`` and ``last_seen`` are normalised to one UTC ISO-8601 shape
    (see :func:`normalize_ts`) so the time-window filters compare like with
    like. A missing ``last_seen`` falls back to ``first_seen``: feeds such as
    ThreatFox and MalwareBazaar send ``last_seen: null`` for indicators seen
    once, and a NULL ``last_seen`` would hide the row from every window.

    The URLhaus export can hold one URL twice, and can be an old copy. There the
    row with the newer date stays, whole. A date more than a day ahead is no date.
    """
    kwargs = dict(kwargs)
    kwargs["indicator"] = normalize_indicator(kwargs["indicator"])
    kwargs["first_seen"] = normalize_ts(kwargs.get("first_seen"))
    kwargs["last_seen"] = normalize_ts(kwargs.get("last_seen")) or kwargs["first_seen"]
    record = feed_record_id(kwargs["source"], parse_record(kwargs.get("raw_json")))
    kwargs["evidence_id"] = make_evidence_id(kwargs["source"], kwargs["indicator"], record)
    kwargs["retrieved_at"] = _now()
    kwargs["horizon"] = _days_ago(-1)
    conn.execute(
        """INSERT INTO iocs (indicator, type, source, first_seen, last_seen,
           tags, confidence, malware_family, threat_type, raw_json,
           evidence_id, retrieved_at)
           VALUES (:indicator, :type, :source, :first_seen, :last_seen,
           :tags, :confidence, :malware_family, :threat_type, :raw_json,
           :evidence_id, :retrieved_at)
           ON CONFLICT(indicator, source) DO UPDATE SET
             first_seen = CASE source WHEN 'urlhaus' THEN :first_seen ELSE first_seen END,
             last_seen = COALESCE(:last_seen, last_seen),
             tags = COALESCE(:tags, tags),
             confidence = COALESCE(:confidence, confidence),
             malware_family = COALESCE(:malware_family, malware_family),
             threat_type = COALESCE(:threat_type, threat_type),
             raw_json = :raw_json,
             evidence_id = :evidence_id,
             retrieved_at = :retrieved_at
           WHERE source != 'urlhaus' OR last_seen IS NULL OR last_seen > :horizon
             OR :last_seen BETWEEN last_seen AND :horizon
        """,
        kwargs,
    )
    return conn.total_changes > 0


def upsert_pulse(conn: sqlite3.Connection, pulse: dict) -> None:
    """Insert or update an OTX pulse."""
    conn.execute(
        """INSERT INTO pulses (pulse_id, name, description, author, created,
           modified, tags, tlp, references_list, adversary, targeted_countries,
           malware_families, attack_ids, raw_json, retrieved_at)
           VALUES (:pulse_id, :name, :description, :author, :created,
           :modified, :tags, :tlp, :references_list, :adversary,
           :targeted_countries, :malware_families, :attack_ids, :raw_json, :retrieved_at)
           ON CONFLICT(pulse_id) DO UPDATE SET
             name = :name,
             description = :description,
             author = :author,
             created = :created,
             modified = :modified,
             tags = :tags,
             tlp = :tlp,
             references_list = :references_list,
             adversary = :adversary,
             targeted_countries = :targeted_countries,
             malware_families = :malware_families,
             attack_ids = :attack_ids,
             raw_json = :raw_json,
             retrieved_at = :retrieved_at
        """,
        {**pulse, "retrieved_at": _now()},
    )


def clear_pulse_indicators(conn: sqlite3.Connection, pulse_id: str) -> None:
    """Forget a pulse's indicators, before storing its current set."""
    conn.execute("DELETE FROM pulse_indicators WHERE pulse_id = ?", (pulse_id,))


def upsert_pulse_indicator(conn: sqlite3.Connection, pulse_id: str, indicator: str, ioc_type: str) -> None:
    """Insert a pulse indicator (ignore duplicates)."""
    indicator = normalize_indicator(indicator)
    conn.execute(
        "INSERT OR IGNORE INTO pulse_indicators (pulse_id, indicator, type, evidence_id)"
        " VALUES (?, ?, ?, ?)",
        (pulse_id, indicator, ioc_type, make_evidence_id("otx", indicator, pulse_id)),
    )


def upsert_vulnerability(conn: sqlite3.Connection, vuln: dict) -> None:
    """Insert or update a CISA KEV vulnerability."""
    conn.execute(
        """INSERT INTO vulnerabilities (cve_id, vendor, product, vulnerability_name,
           description, date_added, due_date, known_ransomware, notes, raw_json)
           VALUES (:cve_id, :vendor, :product, :vulnerability_name,
           :description, :date_added, :due_date, :known_ransomware, :notes, :raw_json)
           ON CONFLICT(cve_id) DO UPDATE SET
             vendor = :vendor,
             product = :product,
             vulnerability_name = :vulnerability_name,
             description = :description,
             date_added = :date_added,
             due_date = :due_date,
             known_ransomware = :known_ransomware,
             notes = :notes,
             raw_json = :raw_json
        """,
        vuln,
    )


def prune_vulnerabilities(conn: sqlite3.Connection, current: set[str]) -> int:
    """Drop CVEs that CISA has withdrawn from the KEV catalog.

    ``current`` is the full catalog. If it is less than half of what is cached
    it is more likely a bad download than a mass withdrawal: raise, drop nothing.
    """
    cached = {r["cve_id"] for r in conn.execute("SELECT cve_id FROM vulnerabilities")}
    if len(current) * 2 < len(cached):
        raise ValueError(f"KEV catalog shrank from {len(cached)} to {len(current)} entries")
    withdrawn = cached - current
    conn.executemany(
        "DELETE FROM vulnerabilities WHERE cve_id = ?", [(cve,) for cve in withdrawn]
    )
    return len(withdrawn)


def migrate_feed_sync(conn: sqlite3.Connection) -> None:
    """Add the columns that a cache written before 0.4.0 lacks."""
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(feed_sync)")}
    if "last_success" in columns:
        return
    # last_success goes last: its presence means the migration finished.
    _add_columns(conn, "feed_sync", "resume_page INTEGER", "window_start TEXT", "last_success TEXT")
    conn.execute(
        # Not OTX: older builds read one page and moved on after failures, so its
        # last sync proves nothing. Left NULL, the next poll reads everything.
        "UPDATE feed_sync SET last_success = last_sync"
        " WHERE status = 'ok' AND last_success IS NULL AND source != 'otx'"
    )
    conn.commit()


def get_resume_point(conn: sqlite3.Connection, source: str) -> tuple[int, str]:
    """The page an unfinished read reached, and when that read began.

    ``(1, now)`` when there is nothing to resume.
    """
    row = conn.execute(
        "SELECT resume_page, window_start FROM feed_sync WHERE source = ?", (source,)
    ).fetchone()
    if row and row["resume_page"] and row["window_start"]:
        return row["resume_page"], row["window_start"]
    return 1, _now()


def set_resume_point(conn: sqlite3.Connection, source: str, page: int | None, window_start: str | None) -> None:
    """Remember where to continue, or clear it with ``None``."""
    conn.execute(
        "UPDATE feed_sync SET resume_page = ?, window_start = ? WHERE source = ?",
        (page, window_start, source),
    )
    conn.commit()


def get_last_success(conn: sqlite3.Connection, source: str) -> str:
    """When this feed last synced without an error, or "" if it never has."""
    row = conn.execute(
        "SELECT last_success FROM feed_sync WHERE source = ?", (source,)
    ).fetchone()
    return (row["last_success"] if row else None) or ""


def claim_download(conn: sqlite3.Connection, source: str, wait: timedelta) -> str | None:
    """Claim the next download, or return None if the last one is too recent.

    One statement, so two pollers cannot both get one. Recorded before the
    download, so one that kills the process still counts. Give the claim to
    :func:`update_feed_sync`: a download can outlast ``wait``.
    """
    now = datetime.now(timezone.utc)
    claimed = conn.execute(
        "INSERT INTO feed_sync (source, last_sync, last_request, status, error_message)"
        " VALUES (:source, :now, :now, 'error', 'The first read has not finished')"
        " ON CONFLICT(source) DO UPDATE SET last_request = :now, last_sync = :now"
        # Another poller may have claimed it just after this one read the clock.
        " WHERE last_request IS NULL OR last_request <= :before OR last_request >= :after",
        {"source": source, "now": now.isoformat(), "before": (now - wait).isoformat(), "after": (now + wait).isoformat()},
    ).rowcount
    conn.commit()
    return now.isoformat() if claimed else None


def holds_claim(conn: sqlite3.Connection, source: str, claim: str) -> bool:
    """Whether no newer download has been claimed. It stays so until the caller commits.

    A write that changes nothing: it takes the lock that a new claim needs.
    """
    return conn.execute(
        "UPDATE feed_sync SET last_request = last_request WHERE source = ? AND last_request = ?", (source, claim)
    ).rowcount == 1


def get_last_read(conn: sqlite3.Connection, source: str) -> dict:
    """What the last whole read of this feed left behind, as its poller saved it."""
    row = conn.execute("SELECT last_read FROM feed_sync WHERE source = ?", (source,)).fetchone()
    return json.loads((row["last_read"] if row else None) or "{}")


def update_feed_sync(conn: sqlite3.Connection, source: str, records_added: int, status: str = "ok", error: str = None, started: str | None = None, complete: bool | None = None, gap: bool = False, claim: str | None = None, read: dict | None = None) -> bool:
    """Record one sync attempt for a feed.

    ``last_sync`` is the last attempt. ``last_success`` moves only when the feed
    was read, so a failure cannot hide the gap it leaves. Pass ``started`` when
    the value is used as a cursor: records published during the poll are then
    picked up by the next one. ``complete`` says whether the whole feed was read,
    and defaults to any status but "error". ``gap`` says that records were
    published and can no longer be read. No later sync brings them back.
    ``read`` is for :func:`get_last_read`. With a ``claim``, nothing is recorded
    and the answer is False if a newer download has been claimed since.
    """
    if source == "otx":
        total = conn.execute("SELECT COUNT(*) FROM pulses").fetchone()[0]
    elif source == "cisa_kev":
        total = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    else:
        total = conn.execute("SELECT COUNT(*) FROM iocs WHERE source = ?", (source,)).fetchone()[0]
    now = _now()
    if complete is None:
        complete = status != "error"
    success = (started or now) if complete else None
    recorded = conn.execute(
        """INSERT INTO feed_sync (source, last_sync, records_added, records_total,
             status, error_message, last_success, last_gap, last_read)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(source) DO UPDATE SET
             last_sync = excluded.last_sync,
             records_added = excluded.records_added,
             records_total = excluded.records_total,
             status = excluded.status,
             error_message = excluded.error_message,
             last_success = COALESCE(excluded.last_success, last_success),
             last_gap = COALESCE(excluded.last_gap, last_gap),
             last_read = COALESCE(excluded.last_read, last_read)
           WHERE ? IS NULL OR last_request = ?
        """,
        (source, now, records_added, total, status, error, success, now if gap else None,
         json.dumps(read) if read else None, claim, claim),
    ).rowcount
    conn.commit()
    return recorded == 1


#: The search index has a row beside the feeds in ``feed_sync``.
SEARCH_INDEX = "search_index"


def mark_index_behind(conn: sqlite3.Connection) -> None:
    """Call before adding rows. Only a rebuild that works clears it."""
    update_feed_sync(conn, SEARCH_INDEX, 0, status="partial", complete=False)


def rebuild_fts(conn: sqlite3.Connection) -> None:
    """Rebuild all FTS5 indexes after bulk inserts.

    Until this runs, a search cannot find what the feeds just added.
    """
    conn.execute("INSERT INTO iocs_fts(iocs_fts) VALUES('rebuild')")
    conn.execute("INSERT INTO pulses_fts(pulses_fts) VALUES('rebuild')")
    conn.execute("INSERT INTO vulns_fts(vulns_fts) VALUES('rebuild')")
    update_feed_sync(conn, SEARCH_INDEX, 0)


# --- Query helpers (used by MCP server) ---


def lookup_indicator(conn: sqlite3.Connection, indicator: str) -> list[dict]:
    """Look up an indicator across all sources.

    A bare IP also matches its ``ip:port`` entries, and the other way round.
    """
    return _match_indicator(conn, "SELECT * FROM iocs WHERE", "indicator", indicator)


def _match_indicator(conn: sqlite3.Connection, select: str, column: str, indicator: str) -> list[dict]:
    normalized = normalize_indicator(indicator)
    forms = spellings(normalized)
    marks = ", ".join("?" * len(forms))
    rows = conn.execute(f"{select} {column} IN ({marks})", forms).fetchall()
    prefix = ip_port_prefix(normalized)
    if prefix:
        # A range, not LIKE, so it uses the index. ";" is the character after ":".
        rows += conn.execute(
            f"{select} {column} >= ? AND {column} < ?", (prefix, prefix[:-1] + ";")
        ).fetchall()
    return [dict(r) for r in rows]


#: One pulse indicator as an observation. It has no dates, so it carries its pulse's.
_PULSE_LISTING = """SELECT pi.indicator, pi.type, pi.evidence_id, 'otx' AS source,
    p.pulse_id, p.name AS pulse_name, p.description, p.author, p.adversary, p.tags,
    p.malware_families, p.references_list, p.created AS first_seen,
    p.modified AS last_seen, COALESCE(p.retrieved_at, p.created_at) AS retrieved_at
    FROM pulse_indicators pi JOIN pulses p ON p.pulse_id = pi.pulse_id WHERE"""


def evidence_is_indexed(conn: sqlite3.Connection) -> bool:
    return conn.execute("PRAGMA user_version").fetchone()[0] >= EVIDENCE_INDEXED


def row_by_evidence_id(conn: sqlite3.Connection, evidence_id: str) -> dict | None:
    """The cached indicator row with this evidence id."""
    if evidence_id.startswith("otx:"):
        select = _PULSE_LISTING.replace("p.pulse_id,", "p.pulse_id, p.raw_json AS record,", 1)
        row = conn.execute(f"{select} pi.evidence_id = ?", (evidence_id,)).fetchone()
    else:
        row = conn.execute("SELECT * FROM iocs WHERE evidence_id = ?", (evidence_id,)).fetchone()
    return dict(row) if row else None


def report_by_evidence_id(conn: sqlite3.Connection, evidence_id: str) -> dict | None:
    """The whole pulse with this evidence id. Few thousand pulses, so no index."""
    for (pulse_id,) in conn.execute("SELECT pulse_id FROM pulses").fetchall():
        if make_evidence_id("otx", "", pulse_id) == evidence_id:
            select = _REPORT.replace("p.pulse_id,", "p.pulse_id, p.raw_json AS record,", 1)
            return dict(conn.execute(f"{select} WHERE p.pulse_id = ?", (pulse_id,)).fetchone())
    return None


def vulnerability_by_evidence_id(conn: sqlite3.Connection, evidence_id: str) -> dict | None:
    """The KEV entry with this evidence id."""
    for (cve,) in conn.execute("SELECT cve_id FROM vulnerabilities").fetchall():
        if make_evidence_id("cisa_kev", cve, cve) == evidence_id:
            return lookup_cve(conn, cve)
    return None


def lookup_urls_on_host(conn: sqlite3.Connection, host: str, limit: int = 20) -> tuple[list[dict], bool]:
    """Find listed URLs on a host, newest first, and whether more exist.

    Kept apart from the host's own listings: one bad URL on a shared host does
    not make the host malicious.
    """
    rows = []
    for low, high in url_ranges(normalize_indicator(host)):
        rows += conn.execute(
            "SELECT * FROM iocs WHERE indicator >= ? AND indicator < ?"
            " ORDER BY last_seen DESC LIMIT ?",
            (low, high, limit + 1),
        ).fetchall()
        rows += conn.execute(
            f"{_PULSE_LISTING} pi.indicator >= ? AND pi.indicator < ?"
            " ORDER BY p.modified DESC LIMIT ?",
            (low, high, limit + 1),
        ).fetchall()
    rows.sort(key=lambda r: r["last_seen"] or "", reverse=True)
    return [dict(r) for r in rows[:limit]], len(rows) > limit


def lookup_indicator_in_pulses(conn: sqlite3.Connection, indicator: str) -> list[dict]:
    """Find OTX pulses containing a specific indicator."""
    return _match_indicator(conn, _PULSE_LISTING, "pi.indicator", indicator)


def search_iocs_fts(
    conn: sqlite3.Connection, query: str, source: str = "", days: int = 30, limit: int = 50, now: datetime | None = None
) -> list[dict]:
    """Full-text search across IOCs."""
    return _search_iocs(conn, query, source, "i.last_seen >= ?", _days_ago(days, now), limit)


def has_older_iocs(conn: sqlite3.Connection, query: str, source: str, days: int, now: datetime) -> bool:
    """Whether the window hides a match, so that "none" does not read as "never"."""
    older = "(i.last_seen < ? OR i.last_seen IS NULL)"
    return bool(_search_iocs(conn, query, source, older, _days_ago(days, now), 1, order=""))


def _search_iocs(conn, query, source, window, cutoff, limit, order="ORDER BY rank, i.id") -> list[dict]:
    query = fts_query(query)
    if not query:
        return []
    rows = conn.execute(
        f"""SELECT i.* FROM iocs i JOIN iocs_fts f ON i.id = f.rowid
            WHERE iocs_fts MATCH ? AND (? = '' OR i.source = ?) AND {window} {order} LIMIT ?""",
        (query, source, source, cutoff, limit),
    ).fetchall()
    return [dict(r) for r in rows]


#: A pulse as a report. raw_json is left out: it can hold thousands of indicators.
_REPORT = """SELECT p.pulse_id, 'otx' AS source, p.name AS pulse_name, p.description, p.author,
    p.adversary, p.tags, p.malware_families, p.attack_ids, p.references_list,
    p.created AS first_seen, p.modified AS last_seen,
    COALESCE(p.retrieved_at, p.created_at) AS retrieved_at FROM pulses p"""


def search_pulses_fts(
    conn: sqlite3.Connection, query: str, tags: str = "", days: int | None = None, limit: int = 30,
    now: datetime | None = None, older: bool = False,
) -> list[dict]:
    """Full-text search across OTX pulses. Any one of ``tags`` is enough.

    ``older`` finds what the window of ``days`` leaves out instead.
    """
    query = fts_query(query)
    if not query:
        return []
    wanted = [t.strip().lower() for t in tags.split(",") if t.strip()]
    tagged = " OR ".join(["instr(lower(p.tags), ?)"] * len(wanted)) or "1"
    rows = conn.execute(
        f"""{_REPORT} JOIN pulses_fts f ON p.rowid = f.rowid
            WHERE pulses_fts MATCH ? AND ({tagged}) AND COALESCE(p.modified, '') {'<' if older else '>='} ?
            ORDER BY rank, p.pulse_id LIMIT ?""",
        (query, *wanted, "" if days is None else _days_ago(days, now)[:19], limit),
    ).fetchall()
    return [dict(r) for r in rows]


def search_vulns_fts(
    conn: sqlite3.Connection, query: str, days: int | None = None, limit: int = 30,
    now: datetime | None = None, older: bool = False,
) -> list[dict]:
    """Full-text search across CISA KEV vulnerabilities. ``older`` as for pulses."""
    query = fts_query(query)
    if not query:
        return []
    rows = conn.execute(
        f"""SELECT v.* FROM vulnerabilities v JOIN vulns_fts f ON v.rowid = f.rowid
           WHERE vulns_fts MATCH ? AND COALESCE(v.date_added, '') {'<' if older else '>='} ?
           ORDER BY rank, v.cve_id LIMIT ?""",
        (query, "" if days is None else _days_ago(days, now)[:10], limit),
    ).fetchall()
    return [dict(r) for r in rows]


def get_recent_iocs(
    conn: sqlite3.Connection, source: str = "", hours: int = 24, limit: int = 100, now: datetime | None = None
) -> list[dict]:
    """Get IOCs from the last N hours, newest first."""
    # Two queries: "? = '' OR source = ?" would keep SQLite from using the index.
    only = "source = ? AND " if source else ""
    rows = conn.execute(
        f"SELECT * FROM iocs WHERE {only}last_seen >= ? ORDER BY last_seen DESC, id LIMIT ?",
        (*([source] if source else []), _hours_ago(hours, now), limit),
    ).fetchall()
    return [dict(r) for r in rows]


def get_recent_pulses(conn: sqlite3.Connection, hours: int, limit: int, now: datetime) -> list[dict]:
    """Get OTX pulses changed in the last N hours, newest first."""
    rows = conn.execute(
        f"{_REPORT} WHERE p.modified >= ? ORDER BY p.modified DESC, p.pulse_id LIMIT ?",
        (_hours_ago(hours, now)[:19], limit),
    ).fetchall()
    return [dict(r) for r in rows]


def get_recent_vulns(conn: sqlite3.Connection, hours: int, limit: int, now: datetime) -> list[dict]:
    """Get KEV entries added in the last N hours. CISA gives only a date, so by whole days."""
    rows = conn.execute(
        "SELECT * FROM vulnerabilities WHERE date_added >= ? ORDER BY date_added DESC, cve_id LIMIT ?",
        (_hours_ago(hours, now)[:10], limit),
    ).fetchall()
    return [dict(r) for r in rows]


def get_recent_summary(
    conn: sqlite3.Connection, hours: int = 24, source: str = "", now: datetime | None = None
) -> dict:
    """Count recent IOCs by source, with the ten most common malware families."""
    rows = conn.execute(
        """SELECT source, malware_family, COUNT(*) AS count FROM iocs
           WHERE last_seen >= ? AND (? = '' OR source = ?)
           GROUP BY source, malware_family ORDER BY source, count DESC, malware_family""",
        (_hours_ago(hours, now), source, source),
    ).fetchall()
    summary = {}
    for r in rows:
        entry = summary.setdefault(r["source"], {"count": 0, "families": []})
        entry["count"] += r["count"]
        if r["malware_family"] and len(entry["families"]) < 10:
            entry["families"].append(r["malware_family"])
    return summary


def lookup_cve(conn: sqlite3.Connection, cve_id: str) -> dict | None:
    """Look up a CVE in the CISA KEV catalog."""
    row = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id.upper(),)).fetchone()
    return dict(row) if row else None


def get_feed_status(conn: sqlite3.Connection) -> list[dict]:
    """Get sync status for all feeds."""
    rows = conn.execute("SELECT * FROM feed_sync ORDER BY source").fetchall()
    return [dict(r) for r in rows]


def get_db_stats(conn: sqlite3.Connection) -> dict:
    """Get overall database statistics."""
    ioc_count = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
    pulse_count = conn.execute("SELECT COUNT(*) FROM pulses").fetchone()[0]
    vuln_count = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    return {"iocs": ioc_count, "pulses": pulse_count, "vulnerabilities": vuln_count}


# --- Helpers ---


def fts_query(text: str) -> str:
    """Turn free text into a safe FTS5 MATCH expression.

    FTS5 gives ``-``, ``.``, ``:``, ``?``, ``"``, ``*`` and ``^`` their own
    meaning, so a raw CVE id, IP, domain or question is a syntax error (or a
    column filter). Each whitespace-separated token becomes a quoted phrase
    with embedded double quotes doubled, which FTS5 treats purely as text;
    the phrases are ANDed, the FTS5 default. Returns "" when there is nothing
    to search for.
    """
    tokens = (text or "").split()
    return " ".join('"' + t.replace('"', '""') + '"' for t in tokens)


def normalize_ts(value) -> str | None:
    """Normalise a feed timestamp to ``YYYY-MM-DDTHH:MM:SS+00:00`` (UTC).

    Accepts the shapes the feeds send: ``2026-09-06 23:30:00 UTC`` (abuse.ch),
    ``2026-09-06 23:30:00`` (naive, read as UTC), a bare date (Feodo), and
    ISO-8601 with ``T``, ``Z`` or an offset. Empty input returns None; an
    unparseable value is returned unchanged rather than discarded.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    candidate = text
    if candidate.upper().endswith(" UTC"):
        candidate = candidate[:-4].strip()
    elif candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return text
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


# Raw-feed keys that may hold an IOC's timestamps, in preference order.
_RAW_FIRST_KEYS = ("first_seen", "first_seen_utc", "date_added")
_RAW_LAST_KEYS = ("last_seen", "last_seen_utc", "last_online")
_CANONICAL_TS = "____-__-__T__:__:__+00:00"


def _from_raw(raw: str | None, keys: tuple[str, ...]):
    data = parse_record(raw)
    for key in keys:
        if data.get(key):
            return data[key]
    return None


def migrate_ioc_timestamps(conn: sqlite3.Connection, batch: int = 2000) -> int:
    """Bring IOC rows written by older versions onto the normalised timestamps.

    Older builds stored feed timestamps verbatim (mixed formats) and read
    ThreatFox's timestamps from keys the API does not send, leaving both
    columns NULL. This rewrites any row whose ``first_seen``/``last_seen`` is
    NULL or not in canonical form, recovering missing values from
    ``raw_json`` where possible. Idempotent: a converted row no longer
    matches the selection. Commits in batches to keep write locks short.
    Returns the number of rows changed.
    """
    changed = 0
    last_id = 0
    while True:
        # In batches: a large cache does not fit in memory with its raw records.
        rows = conn.execute(
            """SELECT id, first_seen, last_seen, raw_json FROM iocs
               WHERE id > ? AND (last_seen IS NULL OR last_seen NOT LIKE ?
                  OR (first_seen IS NOT NULL AND first_seen NOT LIKE ?))
               ORDER BY id LIMIT ?""",
            (last_id, _CANONICAL_TS, _CANONICAL_TS, batch),
        ).fetchall()
        if not rows:
            return changed
        last_id = rows[-1]["id"]
        for row in rows:
            first = row["first_seen"] or _from_raw(row["raw_json"], _RAW_FIRST_KEYS)
            last = row["last_seen"] or _from_raw(row["raw_json"], _RAW_LAST_KEYS)
            new_first = normalize_ts(first)
            new_last = normalize_ts(last) or new_first
            if (new_first, new_last) == (row["first_seen"], row["last_seen"]):
                continue
            conn.execute(
                "UPDATE iocs SET first_seen = ?, last_seen = ? WHERE id = ?",
                (new_first, new_last, row["id"]),
            )
            changed += 1
        conn.commit()


def migrate_indicators(conn: sqlite3.Connection) -> int:
    """Normalise indicators cached before 0.4.0.

    Two rows that become the same indicator are merged, keeping the widest
    dates. Pulse indicators are not touched: the next OTX poll replaces them.
    """
    changed = [
        (row["id"], normalized)
        for row in conn.execute("SELECT id, indicator FROM iocs")
        if (normalized := normalize_indicator(row["indicator"])) != row["indicator"]
    ]
    for row_id, normalized in changed:
        updated = conn.execute(
            "UPDATE OR IGNORE iocs SET indicator = ? WHERE id = ?", (normalized, row_id)
        )
        if updated.rowcount:
            continue
        conn.execute(
            """UPDATE iocs SET
                 first_seen = MIN(COALESCE(iocs.first_seen, old.first_seen),
                                  COALESCE(old.first_seen, iocs.first_seen)),
                 last_seen = MAX(COALESCE(iocs.last_seen, old.last_seen),
                                 COALESCE(old.last_seen, iocs.last_seen))
               FROM (SELECT * FROM iocs WHERE id = ?) AS old
               WHERE iocs.indicator = ? AND iocs.source = old.source""",
            (row_id, normalized),
        )
        conn.execute("DELETE FROM iocs WHERE id = ?", (row_id,))
    conn.commit()
    return len(changed)


def index_evidence(conn: sqlite3.Connection, batch: int = 2000) -> None:
    """Give rows written by a version before 0.5.0 an evidence id and a JSON record.

    An interrupted run continues: finished rows have an id. With nothing to do
    the index answers at once.
    """
    last_id = 0
    while True:
        rows = conn.execute(
            "SELECT id, indicator, source, raw_json, created_at FROM iocs"
            " WHERE id > ? AND evidence_id IS NULL ORDER BY id LIMIT ?",
            (last_id, batch),
        ).fetchall()
        if not rows:
            break
        last_id = rows[-1]["id"]
        updates = []
        for row in rows:
            record = parse_record(row["raw_json"])
            found = make_evidence_id(row["source"], row["indicator"], feed_record_id(row["source"], record))
            raw = json.dumps(record) if record else row["raw_json"]
            updates.append((found, normalize_ts(row["created_at"]), raw, row["id"]))
        conn.executemany(
            "UPDATE iocs SET evidence_id = ?, retrieved_at = ?, raw_json = ? WHERE id = ?", updates
        )
        conn.commit()

    rows = conn.execute(
        "SELECT id, pulse_id, indicator FROM pulse_indicators WHERE evidence_id IS NULL"
    ).fetchall()
    for row in rows:
        indicator = normalize_indicator(row["indicator"])
        updated = conn.execute(
            "UPDATE OR IGNORE pulse_indicators SET indicator = ?, evidence_id = ? WHERE id = ?",
            (indicator, make_evidence_id("otx", indicator, row["pulse_id"]), row["id"]),
        )
        if not updated.rowcount:  # The pulse already lists the normalised form.
            conn.execute("DELETE FROM pulse_indicators WHERE id = ?", (row["id"],))
    conn.execute("CREATE INDEX IF NOT EXISTS idx_iocs_evidence ON iocs(evidence_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pulse_ind_evidence ON pulse_indicators(evidence_id)")
    conn.commit()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _days_ago(days: int, now: datetime | None = None) -> str:
    return _hours_ago(days * 24, now)


def _hours_ago(hours: int, now: datetime | None = None) -> str:
    return ((now or datetime.now(timezone.utc)) - timedelta(hours=hours)).isoformat(timespec="seconds")
