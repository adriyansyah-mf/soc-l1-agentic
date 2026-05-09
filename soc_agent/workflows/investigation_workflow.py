"""Host-centric investigation scaffolding."""

from __future__ import annotations

from soc_agent.memory.repository import MemoryRepository
from soc_agent.siem import get_alert_source
from soc_agent.siem.protocol import AlertSource


async def host_investigation_context(
    *,
    memory: MemoryRepository,
    siem: AlertSource,
    hostname: str,
    limit_cases: int = 10,
) -> dict:
    """Pull recent correlated events + recent alerts for a host from the configured SIEM."""
    rows = memory.recent_correlations_for("host_agent", hostname, limit=limit_cases)
    recent_alerts = await siem.list_alerts(hostname=hostname, size=25)
    return {
        "hostname": hostname,
        "recent_correlation_rows": [{"alert_id": a, "payload": p, "at": ts} for a, p, ts in rows],
        "recent_alerts": [a.model_dump(mode="json") for a in recent_alerts[:10]],
    }
