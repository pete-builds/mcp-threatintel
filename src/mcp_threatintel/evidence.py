"""The evidence contract: what a finding looks like, and what it may claim.

Pure functions over cached rows and a clock, so the same cache, query and time
give the same answer. See docs/decisions/0001-evidence-contract.md.

Two rules hold everywhere here. ``reasons`` and ``limitations`` are written by
this code and never quote a feed. Feed text goes under ``untrusted_text`` only.
"""

import ast
import hashlib
import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone

from mcp_threatintel.indicators import indicator_type

SCHEMA = "threatintel/1"

#: Sources run by the same operator are one voice, not several.
OPERATORS = {
    "feodo": "abuse.ch",
    "malwarebazaar": "abuse.ch",
    "threatfox": "abuse.ch",
    "urlhaus": "abuse.ch",
    "otx": "otx",
}

#: Which sources can list which kind of indicator.
SOURCES_FOR = {
    "ip": ("feodo", "otx", "threatfox"),
    "domain": ("otx", "threatfox"),
    "url": ("otx", "threatfox", "urlhaus"),
    "hash": ("malwarebazaar", "otx", "threatfox"),
}

#: Days until a listing is stale. Judgments, not measurements. None is never.
STALE_AFTER_DAYS = {"ip": 30, "url": 30, "domain": 90, "hash": None}

#: The poller runs hourly, so a day without a good sync is an outage.
SYNC_MAX_AGE = timedelta(hours=24)

#: How long a gap in a feed keeps its state at "partial". By then most of the
#: missed listings would be stale.
GAP_MATTERS_FOR = timedelta(days=30)

MAX_OBSERVATIONS = 50

ABSENCE = "Feeds list known threats. Absence is not evidence of safety."
CACHE_SCOPE = "The cache holds only what each feed published while this server was polling it."
COMMUNITY = "OTX pulses are community reports. They can include harmless hosts."
INDEPENDENCE = "Independent means run by different operators. Both may still repeat one original report."

_ABUSE_CH = re.compile(r"abuse\.ch|abuse_ch|urlhaus|threatfox|malware ?bazaar|feodo ?tracker", re.IGNORECASE)


def kind_of(ioc_type: str | None) -> str:
    """"hash_md5" and "hash_sha256" follow the same rules."""
    return (ioc_type or "").split("_")[0]


# --- Records ---------------------------------------------------------------


def parse_record(raw: str | None) -> dict:
    """The stored upstream record, or {} if it cannot be read.

    Versions before 0.5.0 stored Python text and not JSON. Such rows come back
    after a rollback, so both forms are read.
    """
    for parse in (json.loads, ast.literal_eval):
        try:
            record = parse(raw or "")
        except Exception:
            continue
        return record if isinstance(record, dict) else {}
    return {}


def make_evidence_id(source: str, indicator: str, record: str) -> str:
    """The same record keeps the same id across restarts, rebuilds and machines."""
    digest = hashlib.sha256("\n".join((source, indicator, record)).encode("utf-8", "replace"))
    return f"{source}:{digest.hexdigest()[:16]}"


def feed_record_id(source: str, raw: dict) -> str:
    """What the source itself calls the record."""
    if source == "malwarebazaar":
        return str(raw.get("sha256_hash") or "")
    if source == "feodo":
        return f"{raw.get('ip_address')}:{raw.get('port')}"
    return str(raw.get("id") or "")


def clean_text(value, limit: int = 200) -> str:
    """Third-party text on one line, without control or invisible characters."""
    text = "".join(
        " " if ch.isspace() else ch
        for ch in str(value)
        if ch.isspace() or not unicodedata.category(ch).startswith("C")
    )
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def clean_record(value, depth: int = 4):
    """A whole upstream record, bounded and cleaned at every level."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, (dict, list)) and depth == 0:
        return "(nested data left out)"
    if isinstance(value, dict):
        return {clean_text(k, 60): clean_record(v, depth - 1) for k, v in list(value.items())[:50]}
    if isinstance(value, list):
        return [clean_record(v, depth - 1) for v in value[:20]]
    return clean_text(value, 1000)


def _text_list(value) -> list[str]:
    """Tags arrive as "a,b" from abuse.ch and as a JSON list from OTX."""
    try:
        items = json.loads(value or "")
    except ValueError:
        items = None
    if not isinstance(items, list):
        items = (value or "").split(",")
    cleaned = [clean_text(item, 100) for item in items[:20]]
    return [item for item in cleaned if item]


# --- Time ------------------------------------------------------------------


def parse_time(value) -> datetime | None:
    """A UTC time, or None if the value is missing or is not one."""
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def iso(value) -> str | None:
    moment = parse_time(value)
    return moment.isoformat(timespec="seconds") if moment else None


# --- Observations ----------------------------------------------------------


def _reference(source: str, row: dict, raw: dict) -> str | None:
    """A link built here from a checked id, never one the feed wrote."""
    record = str(raw.get("id") or "")
    if source == "threatfox" and re.fullmatch(r"[0-9]+", record):
        return f"https://threatfox.abuse.ch/ioc/{record}/"
    if source == "urlhaus" and re.fullmatch(r"[0-9]+", record):
        return f"https://urlhaus.abuse.ch/url/{record}/"
    sample = str(raw.get("sha256_hash") or "")
    if source == "malwarebazaar" and re.fullmatch(r"[0-9a-fA-F]{64}", sample):
        return f"https://bazaar.abuse.ch/sample/{sample.lower()}/"
    if source == "feodo" and indicator_type(row["indicator"]) == "ip":
        return f"https://feodotracker.abuse.ch/browse/host/{row['indicator']}/"
    pulse = str(row.get("pulse_id") or "")
    if source == "otx" and re.fullmatch(r"[0-9a-zA-Z]+", pulse):
        return f"https://otx.alienvault.com/pulse/{pulse}"
    return None


def _operator(row: dict) -> str:
    """Whose finding this is. A pulse that cites abuse.ch repeats abuse.ch."""
    operator = OPERATORS.get(row["source"], row["source"])
    if operator == "otx":
        written = ("pulse_name", "description", "author", "tags", "references_list")
        if any(_ABUSE_CH.search(str(row.get(field) or "")) for field in written):
            return "abuse.ch"
    return operator


def observe(row: dict, now: datetime) -> dict:
    """One cached row as one observation."""
    source, indicator = row["source"], row["indicator"]
    raw = parse_record(row.get("raw_json"))
    ioc_type = indicator_type(indicator)
    kind = kind_of(ioc_type)

    seen = parse_time(row.get("last_seen"))
    if seen and seen > now + timedelta(days=1):
        seen = None  # A date in the future says nothing about age.
    limit = STALE_AFTER_DAYS.get(kind, 30)
    stale = None if seen is None else limit is not None and now - seen > timedelta(days=limit)

    text = {
        # A URL path is free text that its author chose.
        "indicator": None if kind in ("ip", "domain", "hash") else clean_text(indicator, 2048),
        "malware_family": clean_text(row.get("malware_family") or ""),
        "malware_families": _text_list(row.get("malware_families")),
        "threat_type": clean_text(row.get("threat_type") or ""),
        "tags": _text_list(row.get("tags")),
        "pulse_name": clean_text(row.get("pulse_name") or ""),
        "author": clean_text(row.get("author") or ""),
        "adversary": clean_text(row.get("adversary") or ""),
    }
    confidence = row.get("confidence")
    observation = {
        "evidence_id": row.get("evidence_id")
        or make_evidence_id(source, indicator, row.get("pulse_id") or feed_record_id(source, raw)),
        "source": source,
        "operator": _operator(row),
        "type": ioc_type or "other",
        "reference": _reference(source, row, raw),
        "first_seen": iso(row.get("first_seen")),
        "last_seen": iso(row.get("last_seen")),
        "retrieved_at": iso(row.get("retrieved_at") or row.get("created_at")),
        "stale": stale,
        "source_confidence": confidence if isinstance(confidence, int) else None,
        "untrusted_text": {k: v for k, v in text.items() if v},
    }
    if not text["indicator"]:
        observation["indicator"] = indicator
    if raw.get("is_compromised") is True:
        observation["compromised_host"] = True
    return observation


def observe_report(row: dict) -> dict:
    """An OTX pulse as a whole, apart from any one indicator in it."""
    text = {
        "pulse_name": clean_text(row.get("pulse_name") or ""),
        "description": clean_text(row.get("description") or "", 500),
        "author": clean_text(row.get("author") or ""),
        "adversary": clean_text(row.get("adversary") or ""),
        "malware_families": _text_list(row.get("malware_families")),
        "attack_ids": _text_list(row.get("attack_ids")),
        "tags": _text_list(row.get("tags")),
    }
    return {
        "evidence_id": make_evidence_id("otx", "", row["pulse_id"]),
        "source": "otx",
        "operator": _operator(row),
        "type": "report",
        "reference": _reference("otx", row, {}),
        "first_seen": iso(row.get("first_seen")),
        "last_seen": iso(row.get("last_seen")),
        "retrieved_at": iso(row.get("retrieved_at")),
        "untrusted_text": {k: v for k, v in text.items() if v},
    }


KEV_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def observe_vulnerability(row: dict, read_at: str | None) -> dict:
    """A KEV entry. Every sync reads the whole catalog, so it is as fresh as the last one."""
    cve = str(row["cve_id"])
    text = {
        "vendor": clean_text(row.get("vendor") or ""),
        "product": clean_text(row.get("product") or ""),
        "name": clean_text(row.get("vulnerability_name") or ""),
        "description": clean_text(row.get("description") or "", 1000),
        "notes": clean_text(row.get("notes") or "", 1000),
    }
    known = re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve)
    return {
        "evidence_id": make_evidence_id("cisa_kev", cve, cve),
        "source": "cisa_kev",
        "operator": "cisa",
        "type": "cve",
        "indicator": cve if known else None,
        "reference": f"{KEV_PAGE}?search_api_fulltext={cve}" if known else KEV_PAGE,
        "date_added": iso(row.get("date_added")),
        "due_date": iso(row.get("due_date")),
        "ransomware_use_known": str(row.get("known_ransomware")).lower() == "known",
        "retrieved_at": iso(read_at),
        "untrusted_text": {k: v for k, v in text.items() if v},
    }


def newest_first(observations: list[dict]) -> list[dict]:
    """A fixed order, so equal caches give equal answers."""
    by_id = sorted(observations, key=lambda o: o["evidence_id"])
    return sorted(by_id, key=lambda o: o["last_seen"] or "", reverse=True)


# --- Coverage --------------------------------------------------------------


def coverage(sources, feeds: dict[str, dict], now: datetime) -> list[dict]:
    """What each relevant source could contribute to this answer."""
    result = []
    for source in sources:
        feed = feeds.get(source) or {}
        success = parse_time(feed.get("last_success"))
        gap = parse_time(feed.get("last_gap"))
        status = feed.get("status")
        if not feed:
            state = "never_synced"
        elif status == "not_configured":
            state = "not_configured"
        elif status == "error":
            state = "failed"
        elif status == "partial":
            state = "partial"
        elif not success or now - success > SYNC_MAX_AGE:
            state = "out_of_date"
        elif gap and now - gap <= GAP_MATTERS_FOR:
            state = "partial"
        else:
            state = "current"
        result.append({"source": source, "state": state, "last_success": iso(success)})
    return result


def absence_status(
    covered: list[dict],
    none_found: str = "Every source that lists this type of indicator is current, and none lists it",
) -> tuple[str, list[str]]:
    """What "nothing found" is worth, given what could be read."""
    asked = [c for c in covered if c["state"] != "not_configured"]
    gaps = [c for c in asked if c["state"] != "current"]
    reasons = [f"No complete, current answer from {c['source']}: {c['state']}" for c in gaps]
    if not [c for c in asked if c["state"] not in ("failed", "never_synced")]:
        return "provider_unavailable", reasons or ["No source for this query is configured"]
    if gaps:
        return "insufficient_evidence", reasons
    return "no_known_match", [none_found]


# --- Assessment ------------------------------------------------------------


def _age(observation: dict, now: datetime) -> str:
    if observation["stale"] is None:
        return "age unknown"
    days = max((now - parse_time(observation["last_seen"])).days, 0)
    text = "last seen today" if days == 0 else f"last seen {days} day{'s' * (days != 1)} ago"
    if observation["stale"]:
        limit = STALE_AFTER_DAYS.get(kind_of(observation["type"]), 30)
        text += f", older than the {limit}-day limit"
    return text


def _families(observation: dict) -> set[str]:
    """Family names reduced so that "win.cobalt_strike" equals "Cobalt Strike"."""
    text = observation["untrusted_text"]
    names = list(text.get("malware_families", []))
    # URLhaus has no family field: its value is the tag list again.
    if text.get("malware_family") and observation["source"] != "urlhaus":
        names.append(re.sub(r"^[a-z0-9]{2,7}\.", "", text["malware_family"]))
    return {name for n in names if (name := re.sub(r"[^a-z0-9]", "", n.lower()))}


def _conflicts(listed: list[dict]) -> list[str]:
    """Disagreements to report. None of them changes the status."""
    found = []
    if len({o["stale"] for o in listed if o["stale"] is not None}) == 2:
        found.append("Conflict: some listings are current and others are stale")
    named = {}
    for o in listed:
        named.setdefault(o["source"], set()).update(_families(o))
    named = [names for names in named.values() if names]
    if any(not a & b for i, a in enumerate(named) for b in named[i + 1 :]):
        found.append("Conflict: sources name different malware families, or use different names for one")
    if any(o.get("compromised_host") for o in listed):
        found.append("The source marks this as a compromised host, so its owner may be a victim")
    return found


def assess(listed: list[dict], covered: list[dict], now: datetime) -> tuple[str, list[str]]:
    """The first rule in the contract's table that applies, and why."""
    if not listed:
        return absence_status(covered)
    reasons = []
    listed = newest_first(listed)
    for source in sorted({o["source"] for o in listed}):
        own = [o for o in listed if o["source"] == source]
        best = next((o for o in own if o["stale"] is not None), own[0])
        reasons.append(f"Listed by {source}, {_age(best, now)}")

    current = sorted({o["operator"] for o in listed if o["stale"] is False})
    if len(current) >= 2:
        status = "confirmed_malicious"
        reasons.append(f"Current listings from {len(current)} independent operators: {', '.join(current)}")
    elif any(o["stale"] is not True for o in listed):
        status = "listed"
        if len({o["source"] for o in listed}) > 1 and len({o["operator"] for o in listed}) == 1:
            reasons.append(f"All of these trace to one operator, {listed[0]['operator']}, so they count once")
    else:
        status = "stale"
    return status, reasons + _conflicts(listed)


def envelope(query: dict, status: str, reasons: list[str], **parts) -> dict:
    """The fields every answer has, in one order."""
    return {
        "schema": SCHEMA,
        "query": query,
        "status": status,
        "reasons": reasons,
        "observations": parts.pop("observations", []),
        **{k: v for k, v in parts.items() if k not in ("coverage", "limitations")},
        "coverage": parts.get("coverage", []),
        "limitations": parts.get("limitations", [ABSENCE]),
    }
