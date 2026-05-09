"""Optional follow-up HTTP fetch for SearXNG result URLs (plain text for LLM context)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from soc_agent.config.settings import Settings


def _strip_html_to_text(html: str) -> str:
    t = re.sub(r"<script[^>]*>[\s\S]*?</script>", " ", html, flags=re.I)
    t = re.sub(r"<style[^>]*>[\s\S]*?</style>", " ", t, flags=re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()


def _hostname_blocked(host: str) -> bool:
    h = (host or "").lower().strip()
    if not h:
        return True
    if h in {"localhost", "0.0.0.0"} or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)
    except ValueError:
        pass
    if h.startswith("127."):
        return True
    if h == "[::1]":
        return True
    return False


def searx_result_urls(sx_data: dict[str, Any], *, max_urls: int) -> list[str]:
    raw = sx_data.get("results")
    if not isinstance(raw, list) or max_urls <= 0:
        return []
    out: list[str] = []
    for item in raw:
        if len(out) >= max_urls:
            break
        if not isinstance(item, dict):
            continue
        u = item.get("url")
        if isinstance(u, str):
            u = u.strip()
            if u.startswith("http://") or u.startswith("https://"):
                out.append(u)
    return out


def url_fetch_allowed(url: str) -> bool:
    p = urlparse(url.strip())
    if p.scheme not in ("http", "https"):
        return False
    host = p.hostname
    if not host:
        return False
    return not _hostname_blocked(host)


def _bullet(name: str, text: str) -> str:
    return f"{name}: {text}"


async def fetch_searx_result_pages(
    sx_data: dict[str, Any],
    *,
    settings: Settings,
) -> list[str]:
    """
    GET the first N result pages, strip HTML to text, return provider bullet lines.

    **Security:** SSRF-hardened (scheme/host/list, no redirects), off by default via settings.
    """
    if not settings.searxng_fetch_pages or sx_data.get("skipped"):
        return []
    urls = searx_result_urls(sx_data, max_urls=settings.searxng_fetch_max_urls)
    if not urls:
        return []
    timeout = httpx.Timeout(settings.searxng_fetch_timeout_seconds)
    bullets: list[str] = []
    headers = {
        "User-Agent": "soc-agent/0.1 (SOC enrichment; +https://github.com/adriyansyah-mf/SIRPNexus)",
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
    }
    max_bytes = 700_000
    for url in urls:
        if not url_fetch_allowed(url):
            continue
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                verify=settings.http_verify_tls,
                follow_redirects=False,
            ) as c:
                r = await c.get(url, headers=headers)
            if r.status_code >= 400:
                continue
            ct = (r.headers.get("content-type") or "").lower()
            if ct and "html" not in ct and "text" not in ct and "xml" not in ct:
                continue
            raw = r.content[:max_bytes].decode("utf-8", errors="replace")
        except (httpx.HTTPError, UnicodeDecodeError, OSError):
            continue
        plain = _strip_html_to_text(raw)
        if not plain:
            continue
        cap = max(200, settings.searxng_fetch_max_chars)
        excerpt = plain[:cap].replace("\n", " ").strip()
        if len(excerpt) < 40:
            continue
        bullets.append(_bullet("searxng_page", f"{url} :: {excerpt}"))
    return bullets
