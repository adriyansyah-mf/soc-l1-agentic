"""IOC → OpenSearch bool query (Wazuh-shaped or ECS) with validation and time bounds."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any

from soc_agent.core.exceptions import IocSearchError
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.models.iocs import IOCType


_FORBIDDEN_IOC_CHARS = frozenset("*?\n\r\x00")
_MAX_IOC_LEN = 512


def normalize_and_classify(raw: str) -> tuple[str, IOCType]:
    """Strip input, classify IOC type, return canonical value for querying."""
    s = (raw or "").strip()
    if not s:
        raise IocSearchError("IOC value is empty")
    if len(s) > _MAX_IOC_LEN:
        raise IocSearchError(f"IOC value exceeds {_MAX_IOC_LEN} characters")
    if any(c in s for c in _FORBIDDEN_IOC_CHARS):
        raise IocSearchError("IOC contains forbidden characters (wildcards / control chars are not allowed)")

    try:
        ip = ipaddress.ip_address(s)
        if isinstance(ip, ipaddress.IPv4Address):
            return str(ip), IOCType.ipv4
        return ip.compressed.lower(), IOCType.ipv6
    except ValueError:
        pass

    low = s.lower()
    if re.fullmatch(r"[a-f0-9]{32}", low):
        return low, IOCType.hash_md5
    if re.fullmatch(r"[a-f0-9]{40}", low):
        return low, IOCType.hash_sha1
    if re.fullmatch(r"[a-f0-9]{64}", low):
        return low, IOCType.hash_sha256

    if re.fullmatch(
        r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        s,
    ) or re.fullmatch(r"(?i)[a-z0-9][a-z0-9.-]{0,253}$", s):
        return low, IOCType.domain

    raise IocSearchError(
        "Unrecognized IOC shape — provide an IPv4/IPv6 address, MD5/SHA1/SHA256 hex, "
        "or a hostname/FQDN label set",
    )


def _phrase(field: str, value: str) -> dict[str, Any]:
    return {"match_phrase": {field: value}}


def _should_clauses_wazuh(
    ioc_type: IOCType,
    value: str,
    *,
    include_full_log: bool,
) -> list[dict[str, Any]]:
    should: list[dict[str, Any]] = []
    if ioc_type in (IOCType.ipv4, IOCType.ipv6):
        for fld in ("data.srcip", "data.dstip", "data.src_ip", "data.dst_ip"):
            should.append(_phrase(fld, value))
    elif ioc_type in (IOCType.hash_md5, IOCType.hash_sha1, IOCType.hash_sha256):
        for fld in ("data.md5", "data.sha1", "data.sha256", "syscheck.md5_after", "syscheck.sha1_after", "syscheck.sha256_after"):
            should.append(_phrase(fld, value))
    elif ioc_type == IOCType.domain:
        for fld in ("data.url", "data.hostname", "predecoder.hostname"):
            should.append(_phrase(fld, value))

    if include_full_log:
        should.append(_phrase("full_log", value))

    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for clause in should:
        key = json.dumps(clause, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(clause)
    return out


def _should_clauses_ecs(
    ioc_type: IOCType,
    value: str,
    *,
    include_full_log: bool,
) -> list[dict[str, Any]]:
    should: list[dict[str, Any]] = []
    if ioc_type in (IOCType.ipv4, IOCType.ipv6):
        for fld in ("source.ip", "destination.ip", "source.address", "destination.address"):
            should.append(_phrase(fld, value))
    elif ioc_type in (IOCType.hash_md5, IOCType.hash_sha1, IOCType.hash_sha256):
        for fld in ("file.hash.md5", "file.hash.sha1", "file.hash.sha256"):
            should.append(_phrase(fld, value))
    elif ioc_type == IOCType.domain:
        for fld in ("dns.question.name", "url.domain", "destination.domain"):
            should.append(_phrase(fld, value))

    if include_full_log:
        should.append(_phrase("message", value))

    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for clause in should:
        key = json.dumps(clause, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(clause)
    return out


def build_ioc_search_body(
    *,
    document_profile: str,
    timestamp_field: str,
    ioc_type: IOCType,
    value: str,
    time_from: datetime,
    time_to: datetime | None,
    size: int,
    include_full_log: bool,
) -> dict[str, Any]:
    """Full `_search` body: time range + at least one IOC clause (never unbounded match_all)."""
    prof = (document_profile or "wazuh").strip().lower()
    if prof == "ecs":
        should = _should_clauses_ecs(ioc_type, value, include_full_log=include_full_log)
    else:
        should = _should_clauses_wazuh(ioc_type, value, include_full_log=include_full_log)

    if not should:
        raise IocSearchError("No query clauses generated for this IOC type")

    ts = (timestamp_field or "@timestamp").strip() or "@timestamp"
    end = time_to if time_to is not None else datetime.now(tz=UTC)
    rng: dict[str, Any] = {
        "gte": time_from.astimezone(UTC).isoformat(),
        "lte": end.astimezone(UTC).isoformat(),
    }

    return {
        "size": size,
        "sort": [{ts: {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"range": {ts: rng}},
                    {"bool": {"should": should, "minimum_should_match": 1}},
                ],
            },
        },
    }


def alert_raw_matches_ioc(alert: NormalizedAlert, needle: str) -> bool:
    """Client-side filter for mock SIEM: substring check over normalized + raw JSON."""
    n = needle.lower()
    parts: list[str] = []
    if alert.full_log:
        parts.append(alert.full_log.lower())
    if alert.srcip:
        parts.append(str(alert.srcip).lower())
    if alert.dstip:
        parts.append(str(alert.dstip).lower())
    parts.append(json.dumps(alert.raw, default=str).lower())
    blob = " ".join(parts)
    return n in blob


def filter_mock_alerts_by_ioc(alerts: list[NormalizedAlert], needle: str) -> list[NormalizedAlert]:
    return [a for a in alerts if alert_raw_matches_ioc(a, needle)]
