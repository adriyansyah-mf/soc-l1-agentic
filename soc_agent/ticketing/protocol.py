"""Case management interface (SIRP / ITSM-agnostic)."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from soc_agent.config.settings import Settings


@runtime_checkable
class TicketingClient(Protocol):
    """
    Minimal contract for incident/case creation used by :mod:`soc_agent.workflows.ticket_workflow`.

    Implementations: :class:`soc_agent.sirpnexus.client.SIRPNexusClient`, future JIRA/ServiceNow adapters.
    """

    @property
    def settings(self) -> Settings: ...

    async def create_case_from_alert(
        self,
        *,
        alert_id: str,
        title: str,
        description: str,
        severity: str = "medium",
        tags: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    async def add_case_task(
        self,
        case_id: str,
        *,
        title: str,
        assigned_to: str = "",
    ) -> dict[str, Any]: ...

    async def add_case_note(self, case_id: str, body_md: str) -> dict[str, Any]: ...

    async def get_case(self, case_id: str) -> dict[str, Any]: ...
