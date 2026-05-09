"""Normalize and aggregate threat intel for LLM consumption."""

from __future__ import annotations

from typing import Any

import asyncio
import ipaddress
from collections.abc import Awaitable, Callable
from urllib.parse import urlparse

from soc_agent.config.settings import Settings
from soc_agent.enrichment.extractor import extract_iocs_from_text
from soc_agent.enrichment.models import EnrichmentSummary, IOCReputationScore
from soc_agent.enrichment.providers import (
    AbuseIPDBProvider,
    GeoIPProvider,
    OTXProvider,
    URLhausProvider,
    VirusTotalProvider,
    WhoisLookupProvider,
)
from soc_agent.enrichment.providers.searxng_search import SearxngSearchProvider
from soc_agent.enrichment.searxng_pages import fetch_searx_result_pages
from soc_agent.memory.repository import MemoryRepository
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.models.iocs import IOC, IOCType


def _bullet(name: str, text: str) -> str:
    return f"{name}: {text}"


def _values_by_type(iocs: list[IOC], t: IOCType) -> list[str]:
    return [i.value for i in iocs if i.type == t]


def _abuseipdb_summary(data: dict[str, Any]) -> str | None:
    if data.get("skipped"):
        return None
    d = data.get("data", {})
    sc = d.get("abuseConfidenceScore")
    if sc is None:
        return None
    return f"abuseConfidenceScore={sc}"


def _vt_summary_generic(data: dict[str, Any], label: str) -> str | None:
    if data.get("skipped") or data.get("not_found"):
        return None
    attr = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats") or {}
    mal = stats.get("malicious")
    sus = stats.get("suspicious")
    if mal is None and sus is None:
        return None
    return _bullet(label, f"malicious={mal} suspicious={sus}")


def _otx_pulse_count(data: dict[str, Any], label: str) -> str | None:
    if data.get("skipped") or data.get("not_found"):
        return None
    pc = data.get("pulse_info", {}).get("count")
    if pc is None:
        return None
    return _bullet(label, f"pulse_count={pc}")


def _urlhaus_host(data: dict[str, Any]) -> str | None:
    st = data.get("query_status")
    if st and st != "ok":
        return None
    refs = data.get("urlhaus_reference")
    if refs:
        return f"references={refs}"
    if data.get("urlhaus_status"):
        return "listed_sample"
    return None


def _severity_at_least(alert_severity: str, floor: str) -> bool:
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return order.get((alert_severity or "medium").lower(), 1) >= order.get(floor.lower(), 1)


def _searx_alert_query_text(alert: NormalizedAlert) -> str:
    parts: list[str] = []
    if alert.rule_name:
        parts.append(alert.rule_name)
    if alert.description:
        parts.append(str(alert.description)[:380])
    if alert.srcip:
        parts.append(alert.srcip)
    return " ".join(parts).strip()


def _searx_ioc_query_terms(iocs: list[IOC]) -> list[str]:
    """Unique IOC tokens suitable for web search (hashes and public endpoints first)."""
    hashes: list[str] = []
    ips: list[str] = []
    domains: list[str] = []
    url_hosts: list[str] = []
    for i in iocs:
        if i.type in (IOCType.hash_md5, IOCType.hash_sha1, IOCType.hash_sha256):
            hashes.append(i.value.strip())
        elif i.type in (IOCType.ipv4, IOCType.ipv6):
            ips.append(i.value.strip())
        elif i.type == IOCType.domain:
            domains.append(i.value.strip())
        elif i.type == IOCType.url:
            try:
                h = urlparse(i.value.strip()).hostname
            except Exception:  # noqa: BLE001
                h = None
            if h:
                url_hosts.append(h)
            else:
                url_hosts.append(i.value.strip()[:200])

    ordered: list[str] = []
    seen: set[str] = set()

    def push_many(values: list[str]) -> None:
        for v in values:
            if len(v) < 3:
                continue
            k = v.lower()
            if k in seen:
                continue
            seen.add(k)
            ordered.append(v)

    push_many(hashes)
    for raw in ips:
        try:
            ip = ipaddress.ip_address(raw)
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
            ):
                continue
        except ValueError:
            pass
        push_many([raw])
    push_many(domains)
    push_many(url_hosts)
    return ordered


def _searx_query_from_iocs(
    iocs: list[IOC],
    alert: NormalizedAlert,
    *,
    max_chars: int,
) -> str:
    terms = _searx_ioc_query_terms(iocs)
    parts: list[str] = []
    used = 0
    for t in terms:
        extra = len(t) + (1 if parts else 0)
        if used + extra > max_chars:
            break
        parts.append(t)
        used += extra
    if not parts:
        return ""
    q = " ".join(parts)
    rn = (alert.rule_name or "").strip()
    if rn and len(q) + 1 + len(rn) <= max_chars:
        q = f"{q} {rn}"
    return q[:max_chars]


def _searx_result_count(data: dict[str, Any]) -> int:
    raw = data.get("results")
    if isinstance(raw, list):
        return len(raw)
    return 0


def _searx_context_snippet(data: dict[str, Any], *, max_results: int, max_chars: int) -> str | None:
    if data.get("skipped"):
        return None
    raw = data.get("results")
    if not isinstance(raw, list):
        return None
    lines: list[str] = []
    for item in raw[:max_results]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        content = str(item.get("content") or "").strip()
        url = str(item.get("url") or "").strip()
        if not (title or content):
            continue
        row = f"{title} — {content} [{url}]"
        lines.append(row[:700])
    if not lines:
        return None
    blob = "\n".join(lines)
    return blob[:max_chars] if blob else None


def _parse_internal_isp_keywords(raw: str) -> tuple[str, ...]:
    if not (raw or "").strip():
        return ()
    parts: list[str] = []
    for chunk in raw.replace("|", ",").split(","):
        t = chunk.strip().lower()
        if t:
            parts.append(t)
    return tuple(dict.fromkeys(parts))


def _geoip_bullet_and_hints(
    data: dict[str, Any],
    *,
    internal_isp_keywords: tuple[str, ...],
) -> tuple[str | None, list[str]]:
    if data.get("status") != "success":
        return None, []
    country = str(data.get("country") or "").strip()
    city = str(data.get("city") or "").strip()
    isp = str(data.get("isp") or "").strip()
    core = f"{country} {city} isp={isp}".strip()
    hints: list[str] = []
    internal = False
    if internal_isp_keywords and isp:
        low = isp.lower()
        internal = any(k in low for k in internal_isp_keywords)
    if internal:
        core += " — org-internal (SOC_GEOIP_INTERNAL_ISP)"
        hints.append(
            "GeoIP ISP matches SOC_GEOIP_INTERNAL_ISP — corporate or known carrier of record; "
            "country/ISP alone is not evidence of malicious external geography."
        )
    return _bullet("geoip", core), hints


class EnrichmentAggregator:
    """Runs TI lookups concurrently; persists raw vendor JSON behind a TTL cache."""

    TTL = 3600.0

    def __init__(self, settings: Settings, memory: MemoryRepository) -> None:
        self._s = settings
        self._mem = memory
        self._abuse = AbuseIPDBProvider(settings)
        self._vt = VirusTotalProvider(settings)
        self._otx = OTXProvider(settings)
        self._urlhaus = URLhausProvider(settings)
        self._whois = WhoisLookupProvider(settings)
        self._geo = GeoIPProvider(settings)
        self._searx = SearxngSearchProvider(settings)
        self._internal_isp_kw = _parse_internal_isp_keywords(settings.geoip_internal_isp_keywords)

    async def _cached(
        self,
        provider_name: str,
        cache_key: str,
        fetch: Callable[[], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        hit = self._mem.cached_provider_json(provider_name, cache_key, self.TTL)
        if hit is not None:
            return hit
        data = await fetch()
        if isinstance(data, dict) and not data.get("skipped"):
            self._mem.put_cached_provider_json(provider_name, cache_key, data)
        return data

    async def enrich_alert(
        self,
        alert: NormalizedAlert,
        *,
        search_query_override: str | None = None,
    ) -> EnrichmentSummary:
        blob = "\n".join(
            x for x in [alert.full_log or "", alert.description or "", str(alert.raw)] if x
        )
        iocs = extract_iocs_from_text(blob)
        bullets: list[str] = []
        risk_samples: list[float] = []
        scores: list[IOCReputationScore] = []
        triage_hints: list[str] = []

        sem = asyncio.Semaphore(8)

        async def gate(run: Callable[[], Awaitable[None]]) -> None:
            async with sem:
                await run()

        async def ingest_ip(ip: str) -> None:
            try:
                ipaddress.ip_address(ip.strip())
            except ValueError:
                return
            abuse, vt, otx, uh, geo = await asyncio.gather(
                self._cached(
                    self._abuse.name,
                    f"lookup_ip:{ip}",
                    lambda: self._abuse.lookup_ip(ip),
                ),
                self._cached(
                    self._vt.name,
                    f"lookup_ip:{ip}",
                    lambda: self._vt.lookup_ip(ip),
                ),
                self._cached(
                    self._otx.name,
                    f"lookup_ip:{ip}",
                    lambda: self._otx.lookup_ip(ip),
                ),
                self._cached(
                    self._urlhaus.name,
                    f"lookup_ip:{ip}",
                    lambda: self._urlhaus.lookup_ip(ip),
                ),
                self._cached(
                    self._geo.name,
                    f"lookup_ip:{ip}",
                    lambda: self._geo.lookup_ip(ip),
                ),
            )
            if s := _abuseipdb_summary(abuse):
                bullets.append(_bullet("abuseipdb", s))
                ac = abuse.get("data", {}).get("abuseConfidenceScore")
                if isinstance(ac, (int, float)):
                    risk_samples.append(min(1.0, float(ac) / 100.0))
            if s := _vt_summary_generic(vt, "virustotal(ip)"):
                bullets.append(s)
                stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = int(stats.get("malicious") or 0)
                tot = sum(int(stats.get(k) or 0) for k in ("harmless", "malicious", "suspicious"))
                if tot:
                    risk_samples.append(min(1.0, mal / tot + 0.1))
            if s := _otx_pulse_count(otx, "otx(ip)"):
                bullets.append(s)
                pc = otx.get("pulse_info", {}).get("count")
                if isinstance(pc, int) and pc > 0:
                    risk_samples.append(min(1.0, 0.2 + min(pc, 10) / 50.0))
            if uh_s := _urlhaus_host(uh):
                bullets.append(_bullet("urlhaus(ip)", uh_s))
                risk_samples.append(0.75)
            g, geo_hints = _geoip_bullet_and_hints(geo, internal_isp_keywords=self._internal_isp_kw)
            if g:
                bullets.append(g)
            triage_hints.extend(geo_hints)

        async def ingest_domain(dom: str) -> None:
            vt, otx, uh, who = await asyncio.gather(
                self._cached(
                    self._vt.name,
                    f"lookup_domain:{dom}",
                    lambda: self._vt.lookup_domain(dom),
                ),
                self._cached(
                    self._otx.name,
                    f"lookup_domain:{dom}",
                    lambda: self._otx.lookup_domain(dom),
                ),
                self._cached(
                    self._urlhaus.name,
                    f"lookup_domain:{dom}",
                    lambda: self._urlhaus.lookup_domain(dom),
                ),
                self._cached(
                    self._whois.name,
                    f"lookup_domain:{dom}",
                    lambda: self._whois.lookup_domain(dom),
                ),
            )
            if s := _vt_summary_generic(vt, "virustotal(domain)"):
                bullets.append(s)
            if s := _otx_pulse_count(otx, "otx(domain)"):
                bullets.append(s)
            if uh_s := _urlhaus_host(uh):
                bullets.append(_bullet("urlhaus(domain)", uh_s))
                risk_samples.append(0.65)
            if who.get("rdap"):
                bullets.append(_bullet("rdap(domain)", "registration metadata queried"))

        async def ingest_hash(h: str) -> None:
            vt, otx = await asyncio.gather(
                self._cached(
                    self._vt.name,
                    f"lookup_hash:{h}",
                    lambda: self._vt.lookup_hash(h),
                ),
                self._cached(
                    self._otx.name,
                    f"lookup_hash:{h}",
                    lambda: self._otx.lookup_hash(h),
                ),
            )
            if s := _vt_summary_generic(vt, "virustotal(hash)"):
                bullets.append(s)
                stats = vt.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = int(stats.get("malicious") or 0)
                if mal:
                    risk_samples.append(min(1.0, 0.5 + mal / 40.0))
            if s := _otx_pulse_count(otx, "otx(hash)"):
                bullets.append(s)

        async def ingest_url(url: str) -> None:
            data = await self._cached(
                self._urlhaus.name,
                f"lookup_url:{url}",
                lambda: self._urlhaus.lookup_url(url),
            )
            if uh_s := _urlhaus_host(data):
                bullets.append(_bullet("urlhaus(url)", uh_s))
                risk_samples.append(0.85)

        searx_eligible = (
            self._s.searxng_enrich_alerts
            and self._s.searxng_base_url
            and _severity_at_least(alert.severity, self._s.searxng_min_alert_severity)
        )
        q_override = (search_query_override or "").strip()
        if searx_eligible:
            cap = self._s.searxng_max_query_chars
            ioc_q = (
                ""
                if q_override
                else _searx_query_from_iocs(iocs, alert, max_chars=cap).strip()
            )
            base_q = q_override or ioc_q or _searx_alert_query_text(alert)
            qtext = base_q[:cap]
            if q_override:
                triage_hints.append(
                    "Web search query was refined via SOC_ALERT_SEARCH_KEYWORDS_LLM; "
                    "treat snippets as hypotheses until IOC/TI backs them.",
                )
            elif ioc_q:
                triage_hints.append(
                    "Web meta-search query built from extracted IOCs (hash / public IP / domain / URL host) "
                    "plus rule name when space allows; snippets are orientation only.",
                )
            if len(qtext) >= 3:
                key = f"context:{qtext[:400]}"
                sx_data = await self._cached(
                    self._searx.name,
                    key,
                    lambda qt=qtext: self._searx.search(qt),
                )
                if sx_data.get("skipped"):
                    triage_hints.append(
                        "Web meta-search unavailable; rely primarily on IOC and threat-intel bullets "
                        f"({sx_data.get('reason', 'skipped')}).",
                    )
                else:
                    rc = _searx_result_count(sx_data)
                    if rc == 0:
                        triage_hints.append(
                            "Web meta-search returned no rows; weight IOC/threat-intel heavily for ticketing.",
                        )
                    else:
                        triage_hints.append(
                            f"Web meta-search added {rc} hit(s); corroborate with IOC/TI before closing.",
                        )
                if chunk := _searx_context_snippet(
                    sx_data,
                    max_results=self._s.searxng_max_results,
                    max_chars=self._s.searxng_max_answer_chars,
                ):
                    bullets.append(_bullet("searxng", chunk))
                if self._s.searxng_fetch_pages:
                    extra_pages = await fetch_searx_result_pages(sx_data, settings=self._s)
                    if extra_pages:
                        triage_hints.append(
                            f"Fetched {len(extra_pages)} search-result page excerpt(s) "
                            "(SOC_SEARXNG_FETCH_PAGES); treat as third-party text, verify if ticketing."
                        )
                    for line in extra_pages:
                        bullets.append(line)

        tasks: list[asyncio.Task[None]] = []

        for ip in _values_by_type(iocs, IOCType.ipv4) + _values_by_type(iocs, IOCType.ipv6):
            tasks.append(
                asyncio.create_task(
                    gate(lambda ip=ip: ingest_ip(ip)),  # noqa: B023 - intentional capture
                ),
            )
        for dom in _values_by_type(iocs, IOCType.domain):
            tasks.append(
                asyncio.create_task(
                    gate(lambda dom=dom: ingest_domain(dom)),
                ),
            )
        for h in (
            _values_by_type(iocs, IOCType.hash_md5)
            + _values_by_type(iocs, IOCType.hash_sha1)
            + _values_by_type(iocs, IOCType.hash_sha256)
        ):
            tasks.append(
                asyncio.create_task(
                    gate(lambda h=h: ingest_hash(h)),
                ),
            )
        for url in _values_by_type(iocs, IOCType.url):
            tasks.append(
                asyncio.create_task(
                    gate(lambda url=url: ingest_url(url)),
                ),
            )

        if tasks:
            await asyncio.gather(*tasks)

        for i in iocs:
            if i.type in (IOCType.ipv4, IOCType.ipv6):
                hits = self._mem.touch_ioc(i.value, i.type.value)
                if hits > 1:
                    sc = min(1.0, 0.25 + 0.1 * hits)
                    scores.append(
                        IOCReputationScore(
                            ioc_value=i.value,
                            ioc_type=i.type.value,
                            score=sc,
                            rationale=f"seen {hits} times in local history",
                        ),
                    )
                    risk_samples.append(sc)

        overall = max(risk_samples) if risk_samples else 0.0
        return EnrichmentSummary(
            iocs=iocs,
            provider_bullets=sorted(set(bullets))[:40],
            reputation=scores,
            overall_risk=round(overall, 3),
            triage_hints=triage_hints[:20],
        )
