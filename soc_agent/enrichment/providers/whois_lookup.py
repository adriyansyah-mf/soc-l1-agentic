"""Best-effort WHOIS via RDAP (MVP).

``https://rdap.verisign.com`` serves Verisign-operated RDAP data for `.com`/`.net` domains
(registration catalogue — not arbitrary web browsing). Failures are soft so enrichment can continue.
"""

from __future__ import annotations

from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.enrichment.providers.base import ThreatIntelProvider


class WhoisLookupProvider(ThreatIntelProvider):
    name = "whois_rdap"

    def __init__(self, settings: Settings) -> None:
        self._s = settings

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        return {"skipped": True, "reason": "IP RDAP not wired (TODO SOAR)"}

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=self._s.whois_rdap_timeout_seconds, verify=self._s.http_verify_tls) as c:
                r = await c.get(f"https://rdap.verisign.com/com/v1/domain/{domain}")
                if r.status_code == 404:
                    return {"not_found": True}
                if r.status_code >= 400:
                    return {"skipped": True, "reason": "http_error", "status": r.status_code}
                return {"rdap": True, "bytes": len(r.text)}
        except httpx.TimeoutException as e:
            return {"skipped": True, "reason": "timeout", "detail": repr(e)}
        except httpx.HTTPError as e:
            return {"skipped": True, "reason": "http_error_exc", "detail": repr(e)}
        except Exception as e:  # noqa: BLE001
            return {"skipped": True, "reason": "unexpected", "detail": repr(e)}

    async def lookup_url(self, url: str) -> dict[str, Any]:
        return {"skipped": True}

    async def lookup_hash(self, h: str) -> dict[str, Any]:
        return {"skipped": True}
