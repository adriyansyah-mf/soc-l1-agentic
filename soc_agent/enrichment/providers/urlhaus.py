"""URLhaus malware URL feed check (public API)."""

from __future__ import annotations

from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.enrichment.providers.base import ThreatIntelProvider


class URLhausProvider(ThreatIntelProvider):
    name = "urlhaus"

    def __init__(self, settings: Settings) -> None:
        self._s = settings

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0, verify=self._s.http_verify_tls) as c:
            r = await c.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": ip},
            )
            if r.status_code in (401, 403):
                return {"skipped": True, "reason": "unauthorized", "status": r.status_code}
            if r.status_code == 429:
                return {"skipped": True, "reason": "rate_limited", "status": 429}
            r.raise_for_status()
            return r.json()

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0, verify=self._s.http_verify_tls) as c:
            r = await c.post(
                "https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": domain},
            )
            if r.status_code in (401, 403):
                return {"skipped": True, "reason": "unauthorized", "status": r.status_code}
            if r.status_code == 429:
                return {"skipped": True, "reason": "rate_limited", "status": 429}
            r.raise_for_status()
            return r.json()

    async def lookup_url(self, url: str) -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=30.0, verify=self._s.http_verify_tls) as c:
            r = await c.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
            if r.status_code in (401, 403):
                return {"skipped": True, "reason": "unauthorized", "status": r.status_code}
            if r.status_code == 429:
                return {"skipped": True, "reason": "rate_limited", "status": 429}
            r.raise_for_status()
            return r.json()

    async def lookup_hash(self, h: str) -> dict[str, Any]:
        return {"skipped": True, "reason": "URLhaus hash lookup not implemented (TODO SOAR)"}
