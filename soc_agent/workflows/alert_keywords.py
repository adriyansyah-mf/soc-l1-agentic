"""Optional LLM step: derive a concise SearXNG query string from normalized alert JSON."""

from __future__ import annotations

import json

from soc_agent.llm.base import LLMChatClient
from soc_agent.llm.guardrails import extract_json_object, sanitize_model_text_fields
from soc_agent.models.alerts import NormalizedAlert

_KEY_SCHEMA = '{"query": "<short search phrase 8-200 chars, no pasted secrets>"}'


async def llm_alert_search_query(llm: LLMChatClient, alert: NormalizedAlert) -> str | None:
    payload = json.dumps(alert.model_dump(mode="json"), default=str)[:8000]
    user = (
        "Produce ONE concise web-search query phrase for open-source/security context "
        "(rule semantics, CVE, malware family, product component). JSON only.\n"
        f"Schema: {_KEY_SCHEMA}\n"
        f"SIEM_ALERT_JSON={payload}"
    )
    raw = await llm.generate(
        system=(
            "You return strict JSON with a single string field `query`. "
            "No markdown, no code fences, no prose outside JSON."
        ),
        user=user[:12000],
        format_json=True,
    )
    try:
        obj = sanitize_model_text_fields(extract_json_object(raw))
    except Exception:
        return None
    q = str(obj.get("query") or "").strip()
    if len(q) < 5 or len(q) > 500:
        return None
    return q
