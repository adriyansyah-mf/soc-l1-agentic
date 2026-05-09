"""Client-side filtering for normalized alerts (shared across SIEM connectors)."""

from __future__ import annotations

from datetime import UTC, datetime

from soc_agent.models.alerts import NormalizedAlert


def apply_alert_filters(
    alerts: list[NormalizedAlert],
    *,
    severity_order: dict[str, int],
    severity_min: str | None,
    rule_id: str | None,
    hostname: str | None,
    time_from: datetime | None,
    time_to: datetime | None,
) -> list[NormalizedAlert]:
    min_rank = severity_order.get((severity_min or "low").lower(), 0)

    def _utc(dt: datetime | None) -> datetime | None:
        if dt is None:
            return None
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)

    tf = _utc(time_from)
    tt = _utc(time_to)

    def keep(a: NormalizedAlert) -> bool:
        if hostname and (a.agent_name or "") != hostname:
            return False
        if rule_id and str(a.rule_id or "") != str(rule_id):
            return False
        if severity_order.get(a.severity.lower(), 0) < min_rank:
            return False
        ats = _utc(a.timestamp)
        if tf and ats and ats < tf:
            return False
        if tt and ats and ats > tt:
            return False
        return True

    return [a for a in alerts if keep(a)]
