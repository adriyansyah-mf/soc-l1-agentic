"""Normalized alert models used across CLI and workflows."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class NormalizedAlert(BaseModel):
    """SOC-agent internal alert representation (SIEM-agnostic)."""

    id: str
    timestamp: datetime | None = None
    rule_id: str | None = None
    rule_name: str | None = None
    level: int | None = Field(default=None, description="Wazuh rule level if present")
    severity: str = "medium"
    agent_id: str | None = None
    agent_name: str | None = None
    manager_name: str | None = None
    srcip: str | None = None
    dstip: str | None = None
    description: str | None = None
    full_log: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)
    mitre_ids: list[str] = Field(default_factory=list)

    def display_ts(self) -> str:
        if self.timestamp is None:
            return ""
        return self.timestamp.isoformat(sep=" ", timespec="seconds")
