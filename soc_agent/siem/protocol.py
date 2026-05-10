"""Typed alert-ingestion interface (SIEM-agnostic)."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol, runtime_checkable

from soc_agent.models.alerts import NormalizedAlert


@runtime_checkable
class AlertSource(Protocol):
    """Any backend that yields :class:`~soc_agent.models.alerts.NormalizedAlert`."""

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
        """Return recent alerts, newest first."""

    async def get_alert(self, alert_id: str) -> NormalizedAlert | None:
        """Fetch a single alert by SIEM document id / stable id."""

    async def search_alerts_by_ioc(
        self,
        *,
        ioc: str,
        time_from: datetime | None = None,
        time_to: datetime | None = None,
        size: int | None = None,
        include_full_log: bool | None = None,
    ) -> list[NormalizedAlert]:
        """Search alert index for documents matching a single IOC (IP / hash / domain).

        Queries are time-bounded and use bool ``should`` clauses (no user-supplied wildcards).
        Implementations should respect ``SIEM_IOC_SEARCH_*`` settings for caps and lookback.
        """
