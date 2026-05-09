"""DTOs aligned with gateway JSON (best-effort; verify against deployment)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class CaseSummary(BaseModel):
    id: str | int | None = None
    title: str | None = None
    status: str | None = None
    severity: str | None = None
