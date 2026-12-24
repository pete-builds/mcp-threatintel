"""Answer breach questions from live services, in the shape of the contract.

These answers are about people, so nothing here is cached and no record gets an
evidence id. Exposed values never reach this module: the clients drop them.
"""

import re
from collections.abc import Awaitable
from datetime import datetime

import httpx

from mcp_threatintel import evidence as ev
from mcp_threatintel.clients.base import BaseClient

MAX_BREACHES = 50

NOT_PROOF = (
    "A breach record shows past exposure, not a compromise today."
    " No record does not prove that an account is safe."
)


async def _ask(lookup: Awaitable) -> tuple[object, str | None]:
    """The reply, or why there is none. The reason never quotes the request."""
    try:
        return await lookup, None
    except httpx.HTTPError as exc:
        return None, BaseClient.failure_reason(exc)
    except (ValueError, TypeError, AttributeError, KeyError):
        return None, "unreadable reply"


def _covered(source: str, state: str, now: datetime) -> list[dict]:
    answered = now if state == "current" else None
    return [{"source": source, "state": state, "last_success": ev.iso(answered)}]


def _unavailable(query: dict, source: str, reason: str, now: datetime, state: str = "failed") -> dict:
    return ev.envelope(
        query, "provider_unavailable", [reason],
        coverage=_covered(source, state, now), limitations=[NOT_PROOF],
    )


def _date(value) -> str | None:
    """Breach dates are often only a year and month."""
    text = str(value or "")
    return text if re.fullmatch(r"[0-9]{4}(-[0-9]{2}){0,2}", text) else ev.iso(value)


async def leakcheck(client, value: str, query_type: str, now: datetime) -> dict:
    query = {"value": value[:2048], "type": query_type[:50]}
    if client is None:
        return _unavailable(
            query, "leakcheck", "LeakCheck is not configured. Set LEAKCHECK_API_KEY in .env.", now, "not_configured"
        )
    data, failure = await _ask(client.lookup(value, query_type=query_type))
    if failure or data.get("available") is False:
        return _unavailable(query, "leakcheck", data["error"] if data else f"LeakCheck lookup failed: {failure}", now)

    observations = [
        {
            "source": "leakcheck",
            "type": "breach",
            "breach_date": _date(r["breach_date"]),
            "retrieved_at": ev.iso(now),
            "password_exposed": r["password_exposed"],
            "hash_exposed": r["hash_exposed"],
            "untrusted_text": {
                "breach": ev.clean_text(r["source"]),
                "account": ev.clean_text(r["account"] or ""),
                "exposed_fields": [ev.clean_text(f, 60) for f in r["exposed_fields"][:30]],
            },
        }
        for r in data["results"]
    ]
    total = data["found"] if isinstance(data["found"], int) else len(observations)
    found = bool(total or observations)
    return ev.envelope(
        query, "found" if found else "no_known_match",
        [f"LeakCheck reports {total} records" if found else "LeakCheck answered and has no record"],
        observations=observations,
        observations_total=total,
        truncated=total > len(observations),
        coverage=_covered("leakcheck", "current", now), limitations=[NOT_PROOF],
    )


def _hibp_breach(breach: dict, now: datetime) -> dict:
    """An allowlist, so a new upstream field cannot appear by itself."""
    name = str(breach.get("Name") or "")
    count = breach.get("PwnCount")
    return {
        "source": "hibp",
        "type": "breach",
        "reference": f"https://haveibeenpwned.com/Breach/{name}" if re.fullmatch(r"[A-Za-z0-9_-]+", name) else None,
        "breach_date": _date(breach.get("BreachDate")),
        "added_date": ev.iso(breach.get("AddedDate")),
        "retrieved_at": ev.iso(now),
        "accounts": count if isinstance(count, int) else None,
        "verified": breach.get("IsVerified") is True,
        "fabricated": breach.get("IsFabricated") is True,
        "untrusted_text": {
            "name": ev.clean_text(name),
            "title": ev.clean_text(breach.get("Title") or ""),
            "domain": ev.clean_text(breach.get("Domain") or ""),
            "exposed_fields": [ev.clean_text(c, 60) for c in (breach.get("DataClasses") or [])[:30]],
        },
    }


def _hibp_answer(query: dict, breaches: list[dict], now: datetime, none_found: str) -> dict:
    return ev.envelope(
        query, "found" if breaches else "no_known_match",
        [] if breaches else [none_found],
        observations=[_hibp_breach(b, now) for b in breaches[:MAX_BREACHES]],
        observations_total=len(breaches),
        truncated=len(breaches) > MAX_BREACHES,
        coverage=_covered("hibp", "current", now), limitations=[NOT_PROOF],
    )


async def hibp_email(client, email: str, configured: bool, now: datetime) -> dict:
    query = {"value": email[:2048], "type": "email"}
    if "@" not in email:
        return ev.envelope(query, "query_failed", ["Not an email address. No lookup was made."])
    if not configured:
        return _unavailable(
            query, "hibp", "HIBP email lookups need a paid key. Set HIBP_API_KEY in .env.", now, "not_configured"
        )
    data, failure = await _ask(client.check_email(email))
    if failure or data.get("available") is False:
        return _unavailable(query, "hibp", data["error"] if data else f"HIBP lookup failed: {failure}", now)
    found = data["breaches"]
    if not isinstance(found, list) or not all(isinstance(b, dict) for b in found):
        return _unavailable(query, "hibp", "HIBP lookup failed: unreadable reply", now)
    return _hibp_answer(query, found, now, "HIBP answered and has no record of this address")


async def hibp_latest(client, now: datetime) -> dict:
    data, failure = await _ask(client.get_latest_breach())
    if failure or not isinstance(data, dict) or not data.get("Name"):
        return _unavailable({}, "hibp", f"HIBP lookup failed: {failure or 'unreadable reply'}", now)
    return _hibp_answer({}, [data], now, "")
