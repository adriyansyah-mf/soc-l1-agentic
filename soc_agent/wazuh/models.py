"""Wazuh-oriented DTOs for indexer hits."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class IndexerSearchHit(BaseModel):
    _id: str | None = None
    _source: dict[str, Any] = Field(default_factory=dict)
    _index: str | None = None
