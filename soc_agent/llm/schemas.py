"""Structured LLM outputs (Pydantic v2)."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class TriageResultSchema(BaseModel):
    """Strict JSON shape returned by the LLM for alert triage."""

    classification: str = Field(..., min_length=1, max_length=512)
    severity: str = Field(..., pattern=r"^(low|medium|high|critical)$")
    confidence: float = Field(..., ge=0.0, le=1.0)
    false_positive_probability: float = Field(..., ge=0.0, le=1.0)
    mitre_attack: list[str] = Field(default_factory=list)
    summary: str = Field(..., min_length=1, max_length=4000)
    recommended_actions: list[str] = Field(default_factory=list, max_length=32)
    reasoning: str = Field(..., min_length=1, max_length=8000)

    @field_validator("mitre_attack", mode="before")
    @classmethod
    def normalize_mitre(cls, v: object) -> list[str]:
        if v is None:
            return []
        if not isinstance(v, list):
            return []
        out: list[str] = []
        for x in v:
            if not isinstance(x, str):
                continue
            t = x.strip().upper()
            if t.startswith("T") and 3 <= len(t) <= 12:
                out.append(t)
        return sorted(set(out))


def triage_schema_json_hint() -> str:
    """Compact schema description for prompting."""
    return (
        '{"classification": str, "severity": "low|medium|high|critical", '
        '"confidence": 0-1 float, "false_positive_probability": 0-1 float, '
        '"mitre_attack": ["Txxxx"], "summary": str, '
        '"recommended_actions": [str], "reasoning": str}'
    )
