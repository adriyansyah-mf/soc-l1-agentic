"""AI triage orchestration: LLM (Ollama / Gemini) → JSON guardrails → Pydantic validation."""

from __future__ import annotations

import json

from pydantic import ValidationError

from soc_agent.core.exceptions import TriageValidationError
from soc_agent.llm.base import LLMChatClient
from soc_agent.llm.guardrails import extract_json_object, sanitize_model_text_fields
from soc_agent.llm.prompts import build_triage_user_message, system_prompt_triage
from soc_agent.llm.schemas import TriageResultSchema, triage_schema_json_hint
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.triage.mitre_mapper import suggest_mitre_from_text
from soc_agent.triage.workflows import apply_enrichment_escalation


class TriageEngine:
    def __init__(self, llm: LLMChatClient) -> None:
        self._llm = llm

    async def triage_alert(
        self,
        alert: NormalizedAlert,
        enrichment_summary: dict,
        enrichment_risk: float,
        *,
        prior_feedback: str | None = None,
    ) -> TriageResultSchema:
        alert_json = json.dumps(alert.model_dump(mode="json"), default=str)
        enr = json.dumps(enrichment_summary, indent=2, default=str)
        user = build_triage_user_message(
            alert_json,
            enr,
            triage_schema_json_hint(),
            prior_analyst_feedback=prior_feedback,
        )
        raw = await self._llm.generate(system=system_prompt_triage(), user=user, format_json=True)

        try:
            obj = sanitize_model_text_fields(extract_json_object(raw))
            result = TriageResultSchema.model_validate(obj)
        except (TriageValidationError, ValueError, ValidationError) as e:
            raise TriageValidationError("Failed to validate triage JSON", details=str(e)) from e

        # Supplement MITRE from heuristics without overriding model (union)
        hints = suggest_mitre_from_text(
            "\n".join(
                x for x in [alert.full_log or "", alert.description or "", result.reasoning] if x
            ),
        )
        merged = sorted({*result.mitre_attack, *[h[0] for h in hints]})
        result = result.model_copy(update={"mitre_attack": merged})
        result = apply_enrichment_escalation(result, enrichment_risk)
        return result
