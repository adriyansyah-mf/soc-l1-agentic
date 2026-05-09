"""Post-process and validate model outputs before use in operations."""

from __future__ import annotations

import json
import re
from typing import Any

from soc_agent.core.exceptions import TriageValidationError


def extract_json_object(text: str) -> dict[str, Any]:
    """Parse first JSON object from model output; strip markdown fences if present."""
    s = text.strip()
    fence = re.match(r"^```(?:json)?\s*([\s\S]*?)\s*```$", s, re.I)
    if fence:
        s = fence.group(1).strip()
    try:
        data = json.loads(s)
    except json.JSONDecodeError:
        # Try to locate outermost {...}
        start, end = s.find("{"), s.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise TriageValidationError("Model output was not valid JSON") from None
        try:
            data = json.loads(s[start : end + 1])
        except json.JSONDecodeError as e:
            raise TriageValidationError("Could not parse JSON object from model") from e
    if not isinstance(data, dict):
        raise TriageValidationError("JSON root must be an object")
    return data


def sanitize_model_text_fields(data: dict[str, Any]) -> dict[str, Any]:
    """Remove control chars and trim strings used in CLI / tickets."""
    cleaned: dict[str, Any] = {}
    for k, v in data.items():
        if isinstance(v, str):
            cleaned[k] = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", v).strip()
        elif isinstance(v, list) and all(isinstance(x, str) for x in v):
            cleaned[k] = [re.sub(r"[\x00-\x1f]", " ", x).strip() for x in v]
        else:
            cleaned[k] = v
    return cleaned
