"""VirusTotal v3 helpers (IP, domain, URL, file hash)."""

from __future__ import annotations

from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.enrichment.providers.base import ThreatIntelProvider


class VirusTotalProvider(ThreatIntelProvider):
    name = "virustotal"

    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._key = (
            settings.virustotal_api_key.get_secret_value() if settings.virustotal_api_key else None
        )

    def _headers(self) -> dict[str, str]:
        return {"x-apikey": self._key or ""}

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        u = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        async with httpx.AsyncClient(timeout=40.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(u, headers=self._headers())
            if r.status_code == 404:
                return {"not_found": True}
            if r.status_code == 429:
                return {"skipped": True, "reason": "rate_limited", "status": 429}
            if r.status_code in (400, 401, 403):
                return {
                    "skipped": True,
                    "reason": "vt_client_error",
                    "status": r.status_code,
                }
            r.raise_for_status()
            return r.json()

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        u = f"https://www.virustotal.com/api/v3/domains/{domain}"
        async with httpx.AsyncClient(timeout=40.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(u, headers=self._headers())
            if r.status_code == 404:
                return {"not_found": True}
            if r.status_code == 429:
                return {"skipped": True, "reason": "rate_limited", "status": 429}
            if r.status_code in (400, 401, 403):
                return {
                    "skipped": True,
                    "reason": "vt_client_error",
                    "status": r.status_code,
                }
            r.raise_for_status()
            return r.json()

    async def lookup_url(self, url: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        return {"skipped": True, "reason": "VT URL id encoding not implemented here (TODO SOAR)"}

    async def lookup_hash(self, h: str) -> dict[str, Any]:
        if not self._key:
            return {"skipped": True, "reason": "no API key"}
        u = f"https://www.virustotal.com/api/v3/files/{h}"
        async with httpx.AsyncClient(timeout=40.0, verify=self._s.http_verify_tls) as c:
            r = await c.get(u, headers=self._headers())
            if r.status_code == 404:
                return {"not_found": True}
            if r.status_code == 429:
                return {"skipped": True, "reason": "rate_limited", "status": 429}
            if r.status_code in (400, 401, 403):
                return {
                    "skipped": True,
                    "reason": "vt_client_error",
                    "status": r.status_code,
                }
            r.raise_for_status()
            return r.json()
