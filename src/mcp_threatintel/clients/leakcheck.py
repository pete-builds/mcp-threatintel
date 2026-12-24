"""LeakCheck API client.

Paid API ($10/mo). 7B+ records from breach dumps, paste sites, dark web.
On-demand lookups only (not polled into cache).
Rate limit: 3 req/sec on Pro API.
"""

import logging

import httpx

from .base import BaseClient

logger = logging.getLogger("threatintel.leakcheck")

#: Records returned per lookup. A domain query can match thousands of people.
MAX_RECORDS = 50


class LeakCheckClient(BaseClient):
    """LeakCheck breach data API client."""

    def __init__(self, api_key: str):
        super().__init__(
            "https://leakcheck.io",
            headers={"X-API-Key": api_key},
            rate_limit=0.35,  # 3 req/sec max
        )

    async def lookup(self, query: str, query_type: str = "auto") -> dict:
        """Look up a value in the breach database.

        Args:
            query: The value to search for (email, domain, username, hash, phone).
            query_type: Type of query. Options: auto, email, domain, username,
                hash, phone. Default: auto (LeakCheck detects the type).

        Returns:
            Dict with match count and breach records.
        """
        params = {"query": query, "type": query_type}
        reason = None
        try:
            data = await self.get("/api/v2/query/", params=params)
            # A refusal can also arrive as HTTP 200.
            if data.get("success") is False:
                reason = "the query was refused"
            elif type(data.get("found")) is not int:
                reason = "unreadable reply"
        except httpx.HTTPError as exc:
            reason = self.failure_reason(exc)
        if reason:
            logger.warning("leakcheck: lookup failed: %s", reason)
            return {
                "query": query,
                "type": query_type,
                "available": False,
                "error": f"LeakCheck lookup failed: {reason}. This is NOT a clean result.",
            }

        found = data["found"]
        results = data.get("result") or []
        logger.info("leakcheck: lookup type=%s found=%d", query_type, found)

        return {
            "query": query,
            "type": query_type,
            "found": found,
            "returned": min(len(results), MAX_RECORDS),
            "truncated": len(results) > MAX_RECORDS,
            "results": [_shape_record(r) for r in results[:MAX_RECORDS]],
        }

    async def lookup_domain(self, domain: str) -> dict:
        """Check all known breaches for a domain.

        Args:
            domain: Domain to check (e.g. "litellm.ai").

        Returns:
            Dict with affected accounts and breach sources.
        """
        return await self.lookup(domain, query_type="domain")


def _shape_record(r: dict) -> dict:
    """Say what was exposed, never the exposed values.

    No part of a password or hash is returned: two characters at each end gave
    away four characters of a five-character password, and a leaked hash can be
    cracked offline. Built from an allowlist, so a new upstream field cannot
    start leaking by itself.
    """
    source = r.get("source") or {}
    return {
        "source": source.get("name", "unknown"),
        "breach_date": source.get("date"),
        "account": _mask_account(r.get("email") or r.get("username")),
        "password_exposed": bool(r.get("password")),
        "hash_exposed": bool(r.get("hash")),
        "exposed_fields": r.get("fields") or [],
    }


def _mask_account(account: str | None) -> str | None:
    """Keep the first character and, for an email, the domain."""
    if not account:
        return None
    local, at, domain = account.rpartition("@")
    if not at:
        local, domain = account, ""
    return f"{local[:1]}***{at}{domain}"
