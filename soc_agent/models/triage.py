"""Triage domain models (non-LLM scoring helpers)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from soc_agent.llm.schemas import TriageResultSchema


class TriageRecord(BaseModel):
    alert_id: str
    triage: TriageResultSchema
    enrichment_digest: str = ""
