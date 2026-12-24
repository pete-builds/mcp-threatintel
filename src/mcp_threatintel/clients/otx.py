"""AlienVault OTX API client.

Free API key required (https://otx.alienvault.com/).
Provides community threat pulses with IOCs and MITRE ATT&CK mappings.
"""

import asyncio
import logging

import httpx

from .base import BaseClient

logger = logging.getLogger("threatintel.otx")

PAGE_ATTEMPTS = 3


class OtxClient(BaseClient):
    """AlienVault OTX API client."""

    def __init__(self, api_key: str):
        super().__init__(
            "https://otx.alienvault.com",
            headers={"X-OTX-API-KEY": api_key},
            rate_limit=0.5,
        )

    async def get_subscribed_page(
        self, page: int, modified_since: str = "", limit: int = 50
    ) -> tuple[list[dict], bool]:
        """Get one page of subscribed pulses, and whether another follows.

        Pages are asked for by number. The "next" URL is upstream text, and
        following it would send the API key wherever it points.
        """
        params = {"limit": limit, "page": page}
        if modified_since:
            params["modified_since"] = modified_since
        for attempt in range(1, PAGE_ATTEMPTS + 1):
            try:
                data = await self.get("/api/v1/pulses/subscribed", params=params)
                return data["results"], bool(data.get("next"))
            except httpx.HTTPError as exc:
                refused = (
                    isinstance(exc, httpx.HTTPStatusError)
                    and exc.response.status_code < 500
                    and exc.response.status_code != 429
                )
                if refused or attempt == PAGE_ATTEMPTS:
                    raise
                logger.warning("otx: page %d failed, retrying", page)
                await asyncio.sleep(self._rate_limit_delay * 2**attempt)
        raise AssertionError("unreachable")

    async def get_pulse_detail(self, pulse_id: str) -> dict:
        """Get full details for a specific pulse."""
        return await self.get(f"/api/v1/pulses/{pulse_id}")

    async def get_indicator(self, indicator_type: str, indicator: str) -> dict:
        """Look up an indicator in OTX.

        Args:
            indicator_type: One of: IPv4, IPv6, domain, hostname, url, FileHash-MD5,
                FileHash-SHA1, FileHash-SHA256, CVE, email
            indicator: The indicator value.
        """
        return await self.get(f"/api/v1/indicators/{indicator_type}/{indicator}/general")

    def shape_pulse(self, p: dict) -> dict:
        """Shape a raw OTX pulse into our schema."""
        import json
        return {
            "pulse_id": p.get("id"),
            "name": p.get("name", ""),
            "description": p.get("description", ""),
            "author": p.get("author_name", ""),
            "created": p.get("created"),
            "modified": p.get("modified"),
            "tags": json.dumps(p.get("tags", [])),
            "tlp": p.get("tlp", ""),
            "references_list": json.dumps(p.get("references", [])),
            "adversary": p.get("adversary", ""),
            "targeted_countries": json.dumps(p.get("targeted_countries", [])),
            "malware_families": json.dumps(p.get("malware_families", [])),
            "attack_ids": json.dumps([_attack_id(a) for a in p.get("attack_ids") or []]),
            "raw_json": json.dumps(p),
        }

    def shape_indicators(self, pulse_id: str, indicators: list[dict]) -> list[tuple]:
        """Extract indicators from a pulse."""
        results = []
        for ind in indicators:
            ioc = ind.get("indicator")
            ioc_type = _otx_type(ind.get("type", ""))
            if ioc and ioc_type:
                results.append((pulse_id, ioc, ioc_type))
        return results


def _attack_id(value) -> str:
    """The technique ID. The subscribed feed sends "T1059"; a pulse's own page
    sends an object with an ``id``."""
    return value.get("id", "") if isinstance(value, dict) else str(value)


def _otx_type(otx_type: str) -> str:
    """Map OTX indicator types to our standard types."""
    mapping = {
        "IPv4": "ip",
        "IPv6": "ip",
        "domain": "domain",
        "hostname": "domain",
        "URL": "url",
        "FileHash-MD5": "hash_md5",
        "FileHash-SHA1": "hash_sha1",
        "FileHash-SHA256": "hash_sha256",
        "email": "email",
        "CVE": "cve",
    }
    return mapping.get(otx_type, otx_type)
