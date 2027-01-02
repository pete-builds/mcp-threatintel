"""Abuse.ch API clients: URLhaus, MalwareBazaar, ThreatFox, Feodo Tracker.

Free API key required since June 2025. Register at https://auth.abuse.ch/
and generate an Auth-Key in your profile. Feodo Tracker JSON feed is still
unauthenticated.
"""

import csv
import hashlib
import json
import logging
import re
from collections.abc import AsyncIterator, Callable
from urllib.parse import quote

import httpx

from mcp_threatintel.evidence import parse_time

from .base import BaseClient

logger = logging.getLogger("threatintel.abusech")


def _abusech_headers(api_key: str) -> dict:
    """Build abuse.ch auth headers."""
    return {"Auth-Key": api_key} if api_key else {}


class FeedError(Exception):
    """The feed answered, but not with data."""


def _records(data, key: str, feed: str) -> list[dict]:
    """Return the records, or raise if the feed refused the query.

    abuse.ch can answer a rejected key or a bad query with HTTP 200 and says so
    only in ``query_status``. Read as "no records", that hides an outage.
    """
    status = data.get("query_status") if isinstance(data, dict) else None
    if status in ("no_result", "no_results"):
        return []
    if status != "ok":
        raise FeedError(f"{feed} refused the query: {status or 'unexpected response'}")
    records = data.get(key)
    if not isinstance(records, list):
        raise FeedError(f"{feed} sent no record list")
    return records


#: The URLhaus export was about 58 MB in December 2026.
EXPORT_MAX_BYTES = 256 * 1024 * 1024
EXPORT_MAX_LINE = 64 * 1024
EXPORT_COLUMNS = {"id", "dateadded", "url", "threat", "tags"}


class URLhausClient(BaseClient):
    """URLhaus: malicious URL database."""

    def __init__(self, api_key: str = ""):
        super().__init__("https://urlhaus-api.abuse.ch", rate_limit=1.0)
        self._api_key = api_key

    def stream_recent(self) -> AsyncIterator[dict | str]:
        """Every URL added in the last 30 days, one at a time.

        An unreadable row comes as text that names it, the same in every export.
        """
        return _stream_export(self, "URLhaus", _read_export)


async def _stream_export(client, feed: str, read: Callable[[httpx.Response], AsyncIterator]) -> AsyncIterator:
    """What ``read`` makes of the feed's recent.csv.

    The URL holds the key, and httpx repeats the URL in its errors. So no
    httpx error leaves this function, not even as the cause of another one.
    Redirects are not followed: the key goes to this host only.
    """
    url = f"{client.base_url}/v2/files/exports/{quote(client._api_key, safe='')}/recent.csv"
    failure = None
    try:
        async with client._client.stream("GET", url, follow_redirects=False) as resp:
            if resp.status_code != 200:
                raise FeedError(f"{feed} export: HTTP {resp.status_code}")
            async for row in read(resp):
                yield row
    except httpx.HTTPError as exc:
        failure = client.failure_reason(exc)
    if failure:
        raise FeedError(f"{feed} export: {failure}")


async def _export_lines(resp: httpx.Response, feed: str, max_bytes: int) -> AsyncIterator[tuple[bytes, bool]]:
    """Each line, and whether it has its line end. Only the last one can lack it."""
    size = 0
    tail = b""
    async for chunk in resp.aiter_bytes():
        size += len(chunk)
        *lines, tail = (tail + chunk).split(b"\n")
        if size > max_bytes or max(map(len, (*lines, tail))) > EXPORT_MAX_LINE:
            raise FeedError(f"{feed} export is larger than expected")
        for line in lines:
            yield line, True
    if tail.strip():
        yield tail, False


def _column_names(line: bytes, needed: set[str], feed: str) -> list[str]:
    """The column names, if this line has them. They are in a comment line."""
    text = line.decode("utf-8", "replace").strip("# \r")
    names = [name.strip(' "') for name in text.split(",")]
    if needed <= set(names):
        return names
    if text and not line.startswith(b"#"):
        raise FeedError(f"{feed} export has no column names this code knows")
    return []


async def _read_export(resp: httpx.Response) -> AsyncIterator[dict | str]:
    columns: list[str] = []
    async for line, ended in _export_lines(resp, "URLhaus", EXPORT_MAX_BYTES):
        if ended and (line.startswith(b"#") or not columns):
            columns = _column_names(line, EXPORT_COLUMNS, "URLhaus") or columns
        elif not columns:
            break
        elif line.strip() and not line.startswith(b"#"):
            row = _export_row(columns, line)
            if row is None and not ended:
                raise FeedError("URLhaus export ends in the middle of a row")
            yield row or _row_name(line)
    if not columns:
        raise FeedError("URLhaus export has no column names this code knows")


def _row_name(line: bytes) -> str:
    """The row's id if it has one. Its other fields can change between exports."""
    record = re.match(rb'"?([0-9]{1,20})"?,', line)
    if record:
        return record[1].decode()
    # Without an id: its text, less url_status and last_online, which change.
    line = re.sub(rb'("https?://[^"]*"),"\w+","[^"]*"', rb"\1", line, count=1)
    return hashlib.sha256(line).hexdigest()[:16]


def _export_row(columns: list[str], line: bytes) -> dict | None:
    """One line of the export, or None if it is malformed."""
    try:
        (values,) = csv.reader([line.decode().rstrip("\r")], strict=True)
    except (csv.Error, ValueError):  # ValueError covers text that is not UTF-8.
        return None
    if len(values) != len(columns):
        return None
    row = {k: None if v in ("", "None") else v for k, v in zip(columns, values)}
    added = (row.pop("dateadded") or "").removesuffix(" UTC")
    if not (row["id"] or "").isdigit() or not row["url"] or not parse_time(added):
        return None
    tags = [t.strip() for t in (row["tags"] or "").split(",") if t.strip()]
    # Stored under the names the URLhaus API uses, like the records cached before.
    record = {**row, "date_added": added, "tags": tags, "urlhaus_reference": row.get("urlhaus_link")}
    record.pop("urlhaus_link", None)
    return {
        "indicator": row["url"],
        "type": "url",
        "source": "urlhaus",
        "first_seen": added,
        "last_seen": added,
        "tags": ",".join(tags),
        "confidence": None,
        "malware_family": ",".join(tags),
        "threat_type": row["threat"] or "",
        "raw_json": json.dumps(record),
    }


#: The export has 48 hours of samples: about 1,500 rows, under 1 MB, in November 2026.
BAZAAR_MAX_BYTES = 16 * 1024 * 1024
BAZAAR_HASHES = {"sha256_hash": 64, "md5_hash": 32, "sha1_hash": 40}
BAZAAR_COLUMNS = {"first_seen_utc", "file_type_guess", "signature", "file_name", *BAZAAR_HASHES}
#: The first four columns. They come before the first text that an uploader chooses.
BAZAAR_START = re.compile(rb'"([^"]*)",\s*"([^"]*)",\s*"([^"]*)",\s*"([^"]*)",')
BETWEEN_FIELDS = re.compile(rb'",\s*"')


class MalwareBazaarClient(BaseClient):
    """MalwareBazaar: malware sample database."""

    def __init__(self, api_key: str = ""):
        super().__init__("https://mb-api.abuse.ch", headers=_abusech_headers(api_key), rate_limit=1.0)
        self._api_key = api_key

    def stream_recent(self) -> AsyncIterator[list[dict] | str]:
        """Every sample added in the last 48 hours, each as one IOC per hash.

        An unreadable row comes as text.
        """
        return _stream_export(self, "MalwareBazaar", _read_bazaar)

    async def get_recent(self, limit: int = 100) -> list[dict]:
        """The latest samples, with the fields that the export lacks."""
        data = await self.post("/api/v1/", data={"query": "get_recent", "selector": str(limit)})
        samples = _records(data, "data", "MalwareBazaar")
        logger.info("malwarebazaar: fetched %d recent samples", len(samples))
        results = []
        for s in samples:
            for hash_type in ["sha256_hash", "md5_hash", "sha1_hash"]:
                h = s.get(hash_type)
                if h:
                    results.append({
                        "indicator": h,
                        "type": f"hash_{hash_type.replace('_hash', '')}",
                        "source": "malwarebazaar",
                        "first_seen": s.get("first_seen"),
                        "last_seen": s.get("last_seen"),
                        "tags": ",".join(s.get("tags", []) or []),
                        "confidence": None,
                        "malware_family": s.get("signature", ""),
                        "threat_type": s.get("file_type", ""),
                        "raw_json": json.dumps(s),
                    })
        return results


async def _read_bazaar(resp: httpx.Response) -> AsyncIterator[list[dict] | str]:
    """The samples of the export.

    An uploader chooses the file name. A name that breaks its row costs the fields
    from there on, and not the sample. If it has a line break, the lines that
    follow are the rest of the name and no rows.
    """
    columns: list[str] = []
    in_name = False  # The row is not finished: this line continues its file name.
    after_broken = False  # A name can have more lines than can be told from here.
    async for line, ended in _export_lines(resp, "MalwareBazaar", BAZAAR_MAX_BYTES):
        if not columns:
            columns = _column_names(line, BAZAAR_COLUMNS, "MalwareBazaar") if ended else []
        elif in_name:
            in_name = len(BETWEEN_FIELDS.findall(line)) < len(columns) - columns.index("file_name") - 1
        elif line.strip() and not line.startswith(b"#"):
            sample = _bazaar_row(columns, line)
            if sample:
                after_broken = False
            elif not ended:
                raise FeedError("MalwareBazaar export ends in the middle of a row")
            elif sample := _bazaar_start(line):
                in_name = len(BETWEEN_FIELDS.findall(line)) < len(columns) - 1
                after_broken = True
            if sample or not after_broken:
                yield sample or _row_name(line)
    if not columns:
        raise FeedError("MalwareBazaar export has no column names this code knows")
    if in_name:
        raise FeedError("MalwareBazaar export ends in the middle of a row")


def _bazaar_row(columns: list[str], line: bytes) -> list[dict] | None:
    """One whole line of the MalwareBazaar export, or None if it is malformed."""
    try:
        (values,) = csv.reader([line.decode().rstrip("\r")], strict=True, skipinitialspace=True)
    except (csv.Error, ValueError):  # ValueError covers text that is not UTF-8.
        return None
    if len(values) != len(columns):
        return None
    return _bazaar_sample({k: None if v in ("", "None", "n/a") else v for k, v in zip(columns, values)})


def _bazaar_start(line: bytes) -> list[dict] | None:
    """The sample from the date and the hashes alone, or None if they are malformed too."""
    start = BAZAAR_START.match(line)
    if not start:
        return None
    values = [None if v in (b"", b"n/a") else v.decode("latin-1") for v in start.groups()]
    return _bazaar_sample(dict(zip(("first_seen_utc", *BAZAAR_HASHES), values)))


def _bazaar_sample(row: dict) -> list[dict] | None:
    """One IOC per hash, or None if the date or a hash is not one."""
    if not row["sha256_hash"] or not parse_time(row["first_seen_utc"]):
        return None
    hashes = {name: row[name] for name in BAZAAR_HASHES if row[name]}
    if not all(re.fullmatch(f"[0-9a-fA-F]{{{BAZAAR_HASHES[name]}}}", h) for name, h in hashes.items()):
        return None
    # Stored under the names the MalwareBazaar API uses.
    record = {"first_seen": row.pop("first_seen_utc"), "file_type": row.pop("file_type_guess", None), **row}
    return [
        {
            "indicator": h,
            "type": f"hash_{name.removesuffix('_hash')}",
            "source": "malwarebazaar",
            "first_seen": record["first_seen"],
            "last_seen": None,
            "tags": None,
            "confidence": None,
            "malware_family": record.get("signature"),
            "threat_type": record["file_type"],
            "raw_json": json.dumps(record),
        }
        for name, h in hashes.items()
    ]


class ThreatFoxClient(BaseClient):
    """ThreatFox: IOC database (IPs, domains, hashes)."""

    def __init__(self, api_key: str = ""):
        super().__init__(
            "https://threatfox-api.abuse.ch",
            headers=_abusech_headers(api_key),
            rate_limit=1.0,
        )

    async def get_recent(self, days: int = 1) -> list[dict]:
        """Get recent IOCs."""
        data = await self.post("/api/v1/", json_data={"query": "get_iocs", "days": days})
        iocs = _records(data, "data", "ThreatFox")
        logger.info("threatfox: fetched %d IOCs (last %d days)", len(iocs), days)
        return [
            {
                "indicator": i.get("ioc"),
                "type": _threatfox_type(i.get("ioc_type", "")),
                "source": "threatfox",
                # The get_iocs API sends "first_seen"/"last_seen" (for example
                # "2020-12-08 13:36:27 UTC", last_seen often null). The *_utc
                # names are kept only as a fallback. upsert_ioc normalises the
                # format and falls back to first_seen when last_seen is null.
                "first_seen": i.get("first_seen") or i.get("first_seen_utc"),
                "last_seen": i.get("last_seen") or i.get("last_seen_utc"),
                "tags": ",".join(i.get("tags", []) or []),
                "confidence": i.get("confidence_level"),
                "malware_family": i.get("malware", ""),
                "threat_type": i.get("threat_type", ""),
                "raw_json": json.dumps(i),
            }
            for i in iocs
            if i.get("ioc")
        ]


class FeodoClient(BaseClient):
    """Feodo Tracker: botnet C2 server blocklist."""

    def __init__(self):
        super().__init__("https://feodotracker.abuse.ch", rate_limit=1.0)

    async def get_blocklist(self) -> list[dict]:
        """Get the recommended C2 IP blocklist."""
        data = await self.get("/downloads/ipblocklist_recommended.json")
        if not isinstance(data, list):
            raise FeedError("Feodo Tracker sent no record list")
        ips = data
        logger.info("feodo: fetched %d C2 IPs", len(ips))
        return [
            {
                "indicator": i.get("ip_address"),
                "type": "ip",
                "source": "feodo",
                "first_seen": i.get("first_seen"),
                "last_seen": i.get("last_online"),
                "tags": i.get("malware", ""),
                "confidence": None,
                "malware_family": i.get("malware", ""),
                "threat_type": "botnet_cc",
                "raw_json": json.dumps(i),
            }
            for i in ips
            if i.get("ip_address")
        ]


def _threatfox_type(ioc_type: str) -> str:
    """Map ThreatFox IOC types to our standard types."""
    mapping = {
        "ip:port": "ip",
        "domain": "domain",
        "url": "url",
        "md5_hash": "hash_md5",
        "sha1_hash": "hash_sha1",
        "sha256_hash": "hash_sha256",
    }
    return mapping.get(ioc_type, ioc_type)
