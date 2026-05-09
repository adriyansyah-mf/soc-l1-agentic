"""AbuseIPDB client (IP only)."""

from __future__ import annotations

from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.enrichment.providers.base import ThreatIntelProvider


class AbuseIPDBProvider(ThreatIntelProvider):
    name = "abuseipdb"

    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._key = (
            settings.abuseipdb_api_key.get_secret_value() if settings.abuseipdb_api_key else None
        )

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": self._key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": "90"}
        async with httpx.AsyncClient(timeout=30.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(url, headers=headers, params=params)
            r.raise_for_status()
            return r.json()

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        return {"skipped": True, "reason": "abuseipdb is IP-only"}

    async def lookup_url(self, url: str) -> dict[str, Any]:
        return {"skipped": True, "reason": "abuseipdb is IP-only"}

    async def lookup_hash(self, h: str) -> dict[str, Any]:
        return {"skipped": True, "reason": "abuseipdb is IP-only"}
