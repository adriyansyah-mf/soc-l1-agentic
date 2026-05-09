"""AlienVault OTX indicators."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import quote

import httpx

from soc_agent.config.settings import Settings
from soc_agent.enrichment.providers.base import ThreatIntelProvider


class OTXProvider(ThreatIntelProvider):
    name = "otx"

    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._key = settings.otx_api_key.get_secret_value() if settings.otx_api_key else None

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        try:
            parsed = ipaddress.ip_address(ip.strip())
        except ValueError:
            return {"skipped": True, "reason": "invalid ip"}
        family = "IPv4" if parsed.version == 4 else "IPv6"
        segment = quote(str(parsed), safe=":")
        u = f"https://otx.alienvault.com/api/v1/indicators/{family}/{segment}/general"
        h = {"X-OTX-API-KEY": self._key}
        async with httpx.AsyncClient(timeout=40.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(u, headers=h)
            if r.status_code == 404:
                return {"not_found": True}
            if r.status_code == 400:
                return {"skipped": True, "reason": "bad_request", "status": 400}
            r.raise_for_status()
            return r.json()

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        u = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
        h = {"X-OTX-API-KEY": self._key}
        async with httpx.AsyncClient(timeout=40.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(u, headers=h)
            if r.status_code == 404:
                return {"not_found": True}
            if r.status_code == 400:
                return {"skipped": True, "reason": "bad_request", "status": 400}
            r.raise_for_status()
            return r.json()

    async def lookup_url(self, url: str) -> dict[str, Any]:
        return {"skipped": True, "reason": "use domain/file pivots (TODO SOAR)"}

    async def lookup_hash(self, h: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        u = f"https://otx.alienvault.com/api/v1/indicators/file/{h}/general"
        headers = {"X-OTX-API-KEY": self._key}
        async with httpx.AsyncClient(timeout=40.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(u, headers=headers)
            if r.status_code == 404:
                return {"not_found": True}
            if r.status_code == 400:
                return {"skipped": True, "reason": "bad_request", "status": 400}
            r.raise_for_status()
            return r.json()
