"""Autopilot SOC desk pipeline: scripted steps reminiscent of analyst runbooks."""

from __future__ import annotations

from dataclasses import dataclass

from soc_agent.config.settings import Settings
from soc_agent.llm.base import LLMChatClient
from soc_agent.llm.schemas import TriageResultSchema
from soc_agent.memory.repository import MemoryRepository
from soc_agent.models.alerts import NormalizedAlert


@dataclass(slots=True)
class OperatorDecision:
    open_ticket: bool
    rationale: str


def _severity_rank(s: str) -> int:
    return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s.lower().strip(), 1)


def triage_classification_blocks_ticket(classification: str) -> bool:
    """
    When the LLM labels the alert as benign / false positive (free-form ``classification`` string),
    automatic ticketing should not open a case — even if SIEM severity is high.
    """
    raw = (classification or "").strip().lower()
    if not raw:
        return False
    norm = raw.replace(" ", "_").replace("-", "_")
    slugs = {
        "false_positive",
        "falsepositive",
        "likely_false_positive",
        "likelyfalsepositive",
        "benign",
        "benign_activity",
        "expected_activity",
        "expected_behavior",
        "noise",
        "non_malicious",
        "true_negative",
        "informational",
        "low_fidelity_alert",
    }
    if norm in slugs:
        return True
    if "false_positive" in norm or "false positive" in raw:
        return True
    if norm.startswith("benign") or raw.startswith("benign "):
        return True
    return False


def resolve_operator_auto_ticket(
    settings: Settings,
    *,
    cli_auto_ticket: bool | None,
) -> bool:
    """CLI overrides env; fallback combines operator-specific + legacy watch toggle."""
    if cli_auto_ticket is not None:
        return cli_auto_ticket
    return bool(settings.operator_auto_ticket or settings.auto_ticket_on_watch)


def ticket_policy_gate(
    settings: Settings,
    triage: TriageResultSchema,
    *,
    min_severity: str | None,
    max_fp_probability: float | None,
    no_ticket: bool,
    ticket_always: bool,
) -> OperatorDecision:
    """Escalate to IR queue when deterministic policy matches tier + false-positive ceiling."""
    if no_ticket:
        return OperatorDecision(False, "operator suppressed ticketing (--no-ticket)")
    if ticket_always:
        return OperatorDecision(True, "forcing ticket (--ticket-always)")
    if triage_classification_blocks_ticket(triage.classification):
        return OperatorDecision(
            False,
            f"AI classification `{triage.classification}` treated as false positive / benign — no auto ticket",
        )
    tier = (
        min_severity
        if min_severity is not None
        else settings.operator_ticket_min_severity
    ).lower()
    cap = (
        settings.operator_ticket_max_fp_probability
        if max_fp_probability is None
        else float(max_fp_probability)
    )

    tri_r = _severity_rank(triage.severity)
    need_r = _severity_rank(tier)
    if tri_r < need_r:
        return OperatorDecision(
            False,
            f"AI severity {triage.severity.upper()} below ticketing tier `{tier}`",
        )
    if triage.false_positive_probability > cap:
        return OperatorDecision(
            False,
            f"FP estimate {triage.false_positive_probability:.2f} exceeds cap {cap:.2f}",
        )
    return OperatorDecision(
        True,
        f"eligible: severity≥{tier} ∧ FP≤{cap:.2f}",
    )


def summarize_correlation_memory(
    memory: MemoryRepository,
    *,
    hostname: str | None,
    srcip: str | None,
) -> list[str]:
    """Cheap analyst hints from SQLite correlations."""
    bullets: list[str] = []
    if hostname:
        rows = memory.recent_correlations_for("host_agent", hostname, limit=8)
        if len(rows) > 1:
            bullets.append(f"Host `{hostname}` correlates across {len(rows)} recent fingerprints")
    if srcip:
        sip_rows = memory.recent_correlations_for("source_ip", srcip, limit=8)
        if sip_rows:
            bullets.append(f"Source `{srcip}` seen in {len(sip_rows)} prior correlation rows")
    return bullets[:8]


async def narrator_blurb(
    llm: LLMChatClient,
    *,
    alert: NormalizedAlert,
    triage: TriageResultSchema,
    enrichment_digest: str,
) -> str:
    """Optional single-sentence SOC voice-over (operator mode)."""
    from soc_agent.core.security import wrap_untrusted_evidence

    wrapped = wrap_untrusted_evidence("TRIAGE_FACTS_JSON", triage.model_dump_json())
    body = (
        f"RULE={alert.rule_name} HOST={alert.agent_name} SRC={alert.srcip}\n"
        f"ENRICHMENT_DIGEST={enrichment_digest}\n{wrapped}"
    )
    return await llm.generate(
        system=(
            "You are a SOC L1 analyst drafting one terse workstation log sentence. "
            "Plain text, max 280 characters, no markdown. Only state what the facts support."
        ),
        user=body[:12000],
        format_json=False,
        stream=False,
    )
