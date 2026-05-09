"""Persistence models for memory layer (SQLite row shapes)."""

from __future__ import annotations

from pydantic import BaseModel


class IOCStat(BaseModel):
    ioc: str
    ioc_type: str
    hit_count: int
