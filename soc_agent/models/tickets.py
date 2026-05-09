"""Ticket payloads for SIRPNexus integration."""

from __future__ import annotations

from pydantic import BaseModel, Field


class TicketCreateRequest(BaseModel):
    title: str
    description: str = ""
    severity: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    tags: list[str] = Field(default_factory=list)
    source_alert_id: str | None = None


class TicketNoteAppend(BaseModel):
    body: str = Field(..., min_length=1, max_length=32000)
