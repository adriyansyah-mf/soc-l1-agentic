"""GeoIP via ip-api.com (HTTP, no key) — lab/MVP; replace with MaxMind in production."""

from __future__ import annotations

from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.enrichment.providers.base import ThreatIntelProvider


class GeoIPProvider(ThreatIntelProvider):
    name = "geoip_ipapi"

    def __init__(self, settings: Settings) -> None:
        self._s = settings

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=15.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp")
            r.raise_for_status()
            return r.json()

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        return {"skipped": True}

    async def lookup_url(self, url: str) -> dict[str, Any]:
        return {"skipped": True}

    async def lookup_hash(self, h: str) -> dict[str, Any]:
        return {"skipped": True}
