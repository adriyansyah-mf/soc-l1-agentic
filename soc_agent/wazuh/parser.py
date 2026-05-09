"""Map Wazuh / OpenSearch alert documents to NormalizedAlert."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from soc_agent.models.alerts import NormalizedAlert


def _parse_ts(v: Any) -> datetime | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v
    if isinstance(v, str):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def parse_wazuh_source(doc_id: str, source: dict[str, Any]) -> NormalizedAlert:
    """Normalize common Wazuh alert fields (4.x style under _source)."""
    data = source.get("data") if isinstance(source.get("data"), dict) else {}
    rule = source.get("rule") if isinstance(source.get("rule"), dict) else {}
    agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    tech = mitre.get("technique_id")
    mitre_ids: list[str] = []
    if isinstance(tech, str) and tech.startswith("T"):
        mitre_ids.append(tech.upper())
    if isinstance(mitre.get("id"), str) and str(mitre["id"]).startswith("T"):
        mitre_ids.append(str(mitre["id"]).upper())

    ts = _parse_ts(source.get("@timestamp")) or _parse_ts(source.get("timestamp"))
    level = rule.get("level")
    try:
        level_int = int(level) if level is not None else None
    except (TypeError, ValueError):
        level_int = None

    sev = "medium"
    if level_int is not None:
        if level_int >= 13:
            sev = "critical"
        elif level_int >= 10:
            sev = "high"
        elif level_int <= 5:
            sev = "low"

    full_log = source.get("full_log") or source.get("message")
    desc = rule.get("description") or data.get("title")

    return NormalizedAlert(
        id=str(doc_id),
        timestamp=ts,
        rule_id=str(rule.get("id")) if rule.get("id") is not None else None,
        rule_name=rule.get("description"),
        level=level_int,
        severity=sev,
        agent_id=str(agent.get("id")) if agent.get("id") is not None else None,
        agent_name=agent.get("name"),
        manager_name=source.get("manager", {}).get("name")
        if isinstance(source.get("manager"), dict)
        else None,
        srcip=data.get("srcip") or data.get("src_ip"),
        dstip=data.get("dstip") or data.get("dst_ip"),
        description=desc if isinstance(desc, str) else None,
        full_log=full_log if isinstance(full_log, str) else None,
        raw=source,
        mitre_ids=sorted(set(mitre_ids)),
    )


def parse_ecs_source(doc_id: str, source: dict[str, Any]) -> NormalizedAlert:
    """Lightweight ECS-style document → :class:`NormalizedAlert` (Elastic/Splunk JSON export, etc.)."""
    ts = _parse_ts(source.get("@timestamp"))
    if ts is None and isinstance(source.get("event"), dict):
        ts = _parse_ts(source["event"].get("created"))

    host = source.get("host") if isinstance(source.get("host"), dict) else {}
    agent = source.get("agent") if isinstance(source.get("agent"), dict) else {}
    hostname = host.get("name") or agent.get("name")
    agent_id = agent.get("id")
    agent_id_s = str(agent_id) if agent_id is not None else None

    rule = source.get("rule") if isinstance(source.get("rule"), dict) else {}
    rule_id_v = rule.get("id") or rule.get("uuid")
    rule_name = rule.get("name") or rule.get("description")

    src = source.get("source") if isinstance(source.get("source"), dict) else {}
    dest = source.get("destination") if isinstance(source.get("destination"), dict) else {}
    srcip = src.get("ip")
    dstip = dest.get("ip")

    message = source.get("message")
    if not isinstance(message, str) and isinstance(source.get("event"), dict):
        message = source["event"].get("original")

    event = source.get("event") if isinstance(source.get("event"), dict) else {}
    sev_n = event.get("severity")
    if sev_n is None:
        try:
            sev_n = int(rule.get("level")) if rule.get("level") is not None else None
        except (TypeError, ValueError):
            sev_n = None

    sev = "medium"
    level_int: int | None = None
    if isinstance(sev_n, (int, float)):
        level_int = int(sev_n)
        if level_int >= 13 or level_int >= 90:
            sev = "critical"
        elif level_int >= 10 or level_int >= 70:
            sev = "high"
        elif level_int <= 5 or level_int <= 21:
            sev = "low"

    mitre_ids: list[str] = []
    threat = source.get("threat") if isinstance(source.get("threat"), dict) else {}
    tech = threat.get("technique")
    if isinstance(tech, dict):
        tid = tech.get("id")
        if isinstance(tid, str) and tid.upper().startswith("T"):
            mitre_ids.append(tid.upper())
    elif isinstance(tech, list):
        for item in tech:
            if isinstance(item, dict):
                tid = item.get("id")
                if isinstance(tid, str) and tid.upper().startswith("T"):
                    mitre_ids.append(tid.upper())

    desc = rule_name or event.get("reason")
    if not isinstance(desc, str):
        desc = message if isinstance(message, str) else None

    full_log = message if isinstance(message, str) else None

    return NormalizedAlert(
        id=str(doc_id),
        timestamp=ts,
        rule_id=str(rule_id_v) if rule_id_v is not None else None,
        rule_name=rule_name if isinstance(rule_name, str) else None,
        level=level_int,
        severity=sev,
        agent_id=agent_id_s,
        agent_name=hostname if isinstance(hostname, str) else None,
        manager_name=None,
        srcip=str(srcip) if srcip else None,
        dstip=str(dstip) if dstip else None,
        description=desc,
        full_log=full_log,
        raw=source,
        mitre_ids=sorted(set(mitre_ids)),
    )
