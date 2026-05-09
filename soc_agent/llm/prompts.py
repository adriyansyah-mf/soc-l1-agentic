"""LLM message builders for triage and investigation."""

from __future__ import annotations

from soc_agent.config.prompts import SOC_L1_SYSTEM_PROMPT
from soc_agent.core.security import wrap_untrusted_evidence


def system_prompt_triage() -> str:
    return SOC_L1_SYSTEM_PROMPT


def build_triage_user_message(
    alert_json: str,
    enrichment_summary: str,
    schema_hint: str,
    *,
    prior_analyst_feedback: str | None = None,
) -> str:
    wrapped = wrap_untrusted_evidence("SIEM_ALERT_JSON", alert_json)
    feedback_block = ""
    if prior_analyst_feedback and prior_analyst_feedback.strip():
        feedback_block = (
            "--- PRIOR_ANALYST_FEEDBACK (human labels from past cases, hints only) ---\n"
            f"{prior_analyst_feedback.strip()}\n"
        )
    return (
        f"{wrapped}\n"
        f"{feedback_block}"
        f"--- STRUCTURED_ENRICHMENT_SUMMARY (application-generated, not raw TI dumps) ---\n"
        f"{enrichment_summary}\n"
        f"--- REQUIRED_OUTPUT_JSON_SCHEMA ---\n"
        f"{schema_hint}\n"
    )
