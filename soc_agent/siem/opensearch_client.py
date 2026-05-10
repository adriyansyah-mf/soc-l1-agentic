"""Generic OpenSearch / Elasticsearch alert index client."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from soc_agent.config.settings import Settings
from soc_agent.core.exceptions import SiemAPIError
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.siem.filters import apply_alert_filters
from soc_agent.siem.ioc_search import build_ioc_search_body, normalize_and_classify
from soc_agent.wazuh.parser import parse_ecs_source, parse_wazuh_source


def _tls_verification_hint(err_text: str) -> str | None:
    low = err_text.lower()
    if "certificate verify failed" in low or "cert_verify_failed" in low.replace(" ", ""):
        return (
            "Python rejected the TLS certificate. For internal CAs set HTTP_VERIFY_TLS=false "
            "(lab only) or trust the CA via system store / SSL_CERT_FILE."
        )
    return None


def _hostname_fields(raw: str) -> list[str]:
    return [x.strip() for x in raw.replace(";", ",").split(",") if x.strip()]


def _parse_hit(settings: Settings, doc_id: str, source: dict[str, Any]) -> NormalizedAlert:
    prof = (settings.siem_document_profile or "wazuh").strip().lower()
    if prof == "ecs":
        return parse_ecs_source(doc_id, source)
    return parse_wazuh_source(doc_id, source)


class OpenSearchSiemClient:
    """Alert source backed by OpenSearch ``_search`` (Wazuh-shaped or ECS `_source`)."""

    def __init__(self, settings: Settings) -> None:
        self._s = settings

    async def _search(self, body: dict[str, Any]) -> list[NormalizedAlert]:
        idx = str(self._s.siem_opensearch_url or "").rstrip("/")
        if not idx:
            raise SiemAPIError("SIEM_OPENSEARCH_URL is required when SOC_SIEM_CONNECTOR=opensearch")
        user = (self._s.siem_opensearch_user or "").strip()
        pw = self._s.siem_opensearch_password.get_secret_value()
        path = f"/{self._s.siem_alerts_index}/_search"
        auth = (user, pw) if user and pw else None
        async with httpx.AsyncClient(base_url=idx, verify=self._s.http_verify_tls) as client:
            try:
                r = await client.post(
                    path,
                    json=body,
                    auth=auth,
                    headers={"Content-Type": "application/json"},
                )
                r.raise_for_status()
                hits = r.json().get("hits", {}).get("hits", [])
            except httpx.HTTPError as e:
                detail = str(e)
                hint = _tls_verification_hint(detail)
                raise SiemAPIError(
                    "OpenSearch search failed" + (f". {hint}" if hint else ""),
                    details=detail,
                ) from e
        out: list[NormalizedAlert] = []
        for h in hits:
            _id = str(h.get("_id", ""))
            src = h.get("_source") if isinstance(h.get("_source"), dict) else {}
            out.append(_parse_hit(self._s, _id or json.dumps(h)[:32], src))
        return out

    async def list_alerts(
        self,
        *,
        severity_min: str | None = None,
        rule_id: str | None = None,
        hostname: str | None = None,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        size: int = 50,
    ) -> list[NormalizedAlert]:
        ts_field = (self._s.siem_timestamp_field or "@timestamp").strip() or "@timestamp"
        must: list[dict[str, Any]] = []
        if time_from or time_to:
            rng: dict[str, Any] = {}
            if time_from:
                rng["gte"] = time_from.astimezone(UTC).isoformat()
            if time_to:
                rng["lte"] = time_to.astimezone(UTC).isoformat()
            must.append({"range": {ts_field: rng}})
        if hostname:
            should: list[dict[str, Any]] = []
            for field in _hostname_fields(self._s.siem_hostname_fields):
                should.extend(
                    [
                        {"match_phrase": {field: hostname}},
                        {"term": {f"{field}.keyword": hostname}},
                    ],
                )
            must.append({"bool": {"should": should, "minimum_should_match": 1}})
        if rule_id:
            rid_field = (self._s.siem_rule_id_field or "rule.id").strip() or "rule.id"
            must.append({"term": {rid_field: rule_id}})

        body = {
            "size": size,
            "sort": [{ts_field: {"order": "desc"}}],
            "query": {"bool": {"must": must or [{"match_all": {}}]}},
        }
        alerts = await self._search(body)
        return apply_alert_filters(
            alerts,
            severity_order=self._s.triage_severity_order,
            severity_min=severity_min,
            rule_id=rule_id,
            hostname=hostname,
            time_from=time_from,
            time_to=time_to,
        )

    async def get_alert(self, alert_id: str) -> NormalizedAlert | None:
        idx = str(self._s.siem_opensearch_url or "").rstrip("/")
        if not idx:
            raise SiemAPIError("SIEM_OPENSEARCH_URL is required when SOC_SIEM_CONNECTOR=opensearch")
        body = {"query": {"ids": {"values": [alert_id]}}, "size": 1}
        found = await self._search(body)
        return found[0] if found else None

    async def search_alerts_by_ioc(
        self,
        *,
        ioc: str,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        size: int | None = None,
        include_full_log: bool | None = None,
    ) -> list[NormalizedAlert]:
        value, ioc_type = normalize_and_classify(ioc)
        cap = int(self._s.siem_ioc_search_max_size)
        req = cap if size is None else min(int(size), cap)
        eff_size = max(1, req)
        use_fl = (
            self._s.siem_ioc_search_full_log if include_full_log is None else include_full_log
        )
        if time_from is None:
            time_from = datetime.now(tz=UTC) - timedelta(
                hours=float(self._s.siem_ioc_search_lookback_hours),
            )

        ts_field = (self._s.siem_timestamp_field or "@timestamp").strip() or "@timestamp"
        prof = (self._s.siem_document_profile or "wazuh").strip().lower()
        body = build_ioc_search_body(
            document_profile=prof,
            timestamp_field=ts_field,
            ioc_type=ioc_type,
            value=value,
            time_from=time_from,
            time_to=time_to,
            size=eff_size,
            include_full_log=use_fl,
        )
        return await self._search(body)
