"""Higher-level triage workflow hooks (SOAR extension points)."""

from __future__ import annotations

from dataclasses import dataclass

from soc_agent.enrichment.models import EnrichmentSummary
from soc_agent.llm.schemas import TriageResultSchema
from soc_agent.memory.repository import MemoryRepository
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.triage.mitre_mapper import suggest_mitre_from_text
from soc_agent.triage.scoring import enrichment_adjustment


@dataclass(slots=True)
class TriageContext:
    alert: NormalizedAlert
    enrichment_digest: str
    triage: TriageResultSchema
    deep_investigation_skipped: bool = False


def correlate_after_triage(
    ctx: TriageContext,
    memory: MemoryRepository,
) -> None:
    """Persist lightweight correlation fingerprints for SOC memory."""
    a = ctx.alert
    blob = "\n".join(x for x in [a.full_log or "", ctx.triage.reasoning] if x)
    memory.correlate("alert_rule", str(a.rule_id or "unknown"), a.id, {"summary": ctx.triage.summary})
    memory.correlate(
        "host_agent",
        str(a.agent_name or "unknown"),
        a.id,
        {"severity": ctx.triage.severity},
    )
    if a.srcip:
        memory.correlate("source_ip", a.srcip, a.id, {"confidence": ctx.triage.confidence})
    for tid, name in suggest_mitre_from_text(blob):
        memory.correlate("mitre", tid, a.id, {"name": name, "confidence": ctx.triage.confidence})


def apply_enrichment_escalation(
    triage: TriageResultSchema,
    enrichment_risk: float,
) -> TriageResultSchema:
    """If TI aggregate risk is high, nudge severity upward vs model output."""
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    rev = {v: k for k, v in order.items()}
    cur = order[triage.severity.lower()]
    dummy = EnrichmentSummary(overall_risk=enrichment_risk)
    bump = enrichment_adjustment(dummy)
    new_rank = min(3, max(cur, bump))
    if new_rank <= cur:
        return triage
    data = triage.model_dump()
    data["severity"] = rev[new_rank]
    data["reasoning"] = (
        triage.reasoning + f" | TI aggregate risk={enrichment_risk:.2f} nudges severity upwards."
    )
    return TriageResultSchema.model_validate(data)
