"""JSON extraction + schema validation."""

import pytest

from soc_agent.llm.guardrails import extract_json_object
from soc_agent.llm.schemas import TriageResultSchema


def test_extract_json_strips_fence():
    text = "```json\n{\"severity\": \"high\", \"confidence\": 0.5, \"false_positive_probability\": 0.1, \"classification\": \"x\", \"summary\": \"y\", \"recommended_actions\": [], \"reasoning\": \"z\", \"mitre_attack\": [\"t1110\"]}\n```"  # noqa: E501
    obj = extract_json_object(text)
    model = TriageResultSchema.model_validate(obj)
    assert model.severity == "high"
    assert "T1110" in model.mitre_attack


def test_invalid_severity_raises():
    bad = {
        "classification": "x",
        "severity": "nope",
        "confidence": 0.5,
        "false_positive_probability": 0.0,
        "summary": "s",
        "recommended_actions": [],
        "reasoning": "r",
    }
    with pytest.raises(Exception):
        TriageResultSchema.model_validate(bad)
