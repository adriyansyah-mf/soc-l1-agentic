"""SearXNG meta-search HTTP client (`/search?format=json`)."""

from __future__ import annotations

from typing import Any

import httpx

from soc_agent.config.settings import Settings

# SearXNG botdetection sometimes blocks httpx's default User-Agent (python-httpx/…).
_DEFAULT_SEARX_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36 SOC-Agent"
)


def _http_error_payload(status: int, text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"skipped": True, "reason": "http_error", "status": status}
    snippet = (text or "").strip().replace("\n", " ")
    if snippet:
        out["body_preview"] = snippet[:400]
    return out


class SearxngSearchProvider:
    """Not a ThreatIntelProvider; used for alert-context web snippets."""

    name = "searxng"

    def __init__(self, settings: Settings) -> None:
        self._s = settings

    async def search(self, query: str) -> dict[str, Any]:
        base = self._s.searxng_base_url
        if not base:
            return {"skipped": True, "reason": "no SEARXNG_URL"}
        q = query.strip()
        if len(q) < 3:
            return {"skipped": True, "reason": "query too short"}
        if len(q) > self._s.searxng_max_query_chars:
            q = q[: self._s.searxng_max_query_chars]

        base_s = str(base).rstrip("/")
        timeout = self._s.searxng_timeout_seconds
        params = {"q": q, "format": "json"}
        ua = (self._s.searxng_http_user_agent or "").strip() or _DEFAULT_SEARX_UA
        headers = {"User-Agent": ua, "Accept": "application/json"}

        async with httpx.AsyncClient(timeout=timeout, verify=self._s.http_verify_tls) as c:
            try:
                r = await c.get(f"{base_s}/search", params=params, headers=headers)
            except httpx.TimeoutException:
                return {"skipped": True, "reason": "timeout"}
            except httpx.RequestError as e:
                return {"skipped": True, "reason": "request_error", "detail": repr(e)}
            if r.status_code >= 400:
                return _http_error_payload(r.status_code, r.text)
            try:
                return r.json()
            except ValueError:
                return {"skipped": True, "reason": "bad_json"}
