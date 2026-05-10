"""End-to-end alert pipeline: ingest → enrich → correlate → persist memory."""

from __future__ import annotations

import json

from soc_agent.config.settings import Settings
from soc_agent.enrichment.aggregator import EnrichmentAggregator
from soc_agent.enrichment.models import EnrichmentSummary
from soc_agent.llm.base import LLMChatClient
from soc_agent.llm.schemas import TriageResultSchema
from soc_agent.memory.repository import MemoryRepository
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.session.metrics import SessionRunMetrics
from soc_agent.triage.engine import TriageEngine
from soc_agent.triage.workflows import TriageContext, correlate_after_triage

_POLICY_STUB_REASONING_PREFIX = (
    "Deterministic SIEM tier gate: external threat intel and LLM triage were skipped."
)


def _learning_prior_block(
    settings: Settings,
    memory: MemoryRepository,
    alert: NormalizedAlert,
) -> str | None:
    if not settings.learning_in_triage or settings.learning_max_hints <= 0:
        return None
    txt = memory.learning_hints_for_prompt(alert, max_hints=settings.learning_max_hints)
    return txt if txt.strip() else None


def _searxng_digest_slice(
    summary: EnrichmentSummary,
    settings: Settings,
    alert: NormalizedAlert,
    *,
    note: str | None = None,
) -> dict[str, object]:
    """Expose SearXNG / web meta-search slice for operator UI + digest JSON."""
    snippets = [
        b
        for b in summary.provider_bullets
        if b.lower().startswith("searxng:") or b.lower().startswith("searxng_page:")
    ]
    kw = ("meta-search", "web search", "searxng")
    hints = [h for h in summary.triage_hints if any(k in h.lower() for k in kw)]
    configured = bool(settings.searxng_base_url and settings.searxng_enrich_alerts)
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    need = order.get(settings.searxng_min_alert_severity.lower(), 1)
    got = order.get((alert.severity or "medium").lower().strip(), 1)
    severity_gate_ok = got >= need
    return {
        "configured": configured,
        "severity_gate_ok": severity_gate_ok,
        "snippets": snippets[:8],
        "hints": hints[:10],
        "note": note,
    }


def _norm_siem_severity(s: str | None) -> str:
    x = (s or "medium").lower().strip()
    return x if x in {"low", "medium", "high", "critical"} else "medium"


def _policy_stub_triage(alert: NormalizedAlert, *, tier_floor: str) -> TriageResultSchema:
    sev = _norm_siem_severity(alert.severity)
    fp = 0.9 if sev == "low" else 0.72
    summary = (
        f"SIEM severity {alert.severity.upper()} is below enrichment floor `{tier_floor}` — "
        "no VirusTotal/URLhaus/OTX lookups and no LLM triage (noise-control policy)."
    )
    return TriageResultSchema(
        classification="tier_skipped_informational",
        severity=sev,
        confidence=0.95,
        false_positive_probability=fp,
        mitre_attack=[],
        summary=summary,
        recommended_actions=[
            "Monitor only unless the same host or source IP gains higher-severity alerts.",
        ],
        reasoning=_POLICY_STUB_REASONING_PREFIX,
    )


async def enrich_and_triage(
    *,
    alert: NormalizedAlert,
    settings: Settings,
    agg: EnrichmentAggregator,
    triage_engine: TriageEngine,
    memory: MemoryRepository,
    persist_correlation: bool = True,
    skip_external_enrichment: bool = False,
    skip_llm: bool = False,
    enrich_tier_floor: str | None = None,
    llm: LLMChatClient | None = None,
    session_metrics: SessionRunMetrics | None = None,
) -> tuple[TriageResultSchema, TriageContext]:
    """
    Run TI + LLM triage, or lighter paths:
    - ``skip_llm`` — stub triage (no TI, no Ollama); used for low SIEM tier in operator/watch.
    - ``skip_external_enrichment`` only — LLM on minimal digest (matches ``triage --skip-enrichment``).
    - ``llm`` — optional; with ``SOC_ALERT_SEARCH_KEYWORDS_LLM`` + SearXNG configured, used to refine the search query before TI.
    """
    if skip_llm:
        floor = enrich_tier_floor or settings.operator_enrich_min_severity
        result = _policy_stub_triage(alert, tier_floor=floor)
        digest = json.dumps(
            {
                "pipeline": "stub",
                "siem_severity": alert.severity,
                "enrich_floor": floor,
                "bullets": [],
                "risk": 0.0,
                "triage_hints": [],
                "searxng": _searxng_digest_slice(
                    EnrichmentSummary(),
                    settings,
                    alert,
                    note="tier_stub_no_enrichment_run",
                ),
            },
            separators=(",", ":"),
            default=str,
        )
        ctx = TriageContext(
            alert=alert,
            enrichment_digest=digest,
            triage=result,
            deep_investigation_skipped=True,
        )
        enrich_risk = 0.0
    elif skip_external_enrichment:
        summary_model = EnrichmentSummary(
            provider_bullets=["external TI skipped (operator / CLI)"],
            overall_risk=0.1,
            iocs=[],
        )
        summary_dict = summary_model.model_dump(mode="json")
        prior = _learning_prior_block(settings, memory, alert)
        result = await triage_engine.triage_alert(
            alert,
            enrichment_summary={
                **summary_dict,
                "provider_bullets": summary_dict.get("provider_bullets"),
                "reputation": summary_dict.get("reputation"),
            },
            enrichment_risk=summary_model.overall_risk,
            prior_feedback=prior,
        )
        digest = json.dumps(
            {
                "bullets": summary_model.provider_bullets[:15],
                "risk": summary_model.overall_risk,
                "triage_hints": summary_model.triage_hints[:12],
                "searxng": _searxng_digest_slice(
                    summary_model,
                    settings,
                    alert,
                    note="external_ti_skipped_searxng_not_run",
                ),
            },
            separators=(",", ":"),
            default=str,
        )
        ctx = TriageContext(alert=alert, enrichment_digest=digest, triage=result)
        enrich_risk = float(summary_model.overall_risk)
    else:
        search_kw: str | None = None
        if (
            llm is not None
            and settings.alert_search_keywords_llm
            and settings.searxng_enrich_alerts
            and settings.searxng_base_url is not None
        ):
            from soc_agent.workflows.alert_keywords import llm_alert_search_query

            try:
                search_kw = await llm_alert_search_query(llm, alert)
            except Exception:
                search_kw = None
        summary_model = await agg.enrich_alert(alert, search_query_override=search_kw)
        summary_dict = summary_model.model_dump(mode="json")
        prior = _learning_prior_block(settings, memory, alert)
        result = await triage_engine.triage_alert(
            alert,
            enrichment_summary={
                **summary_dict,
                "provider_bullets": summary_dict.get("provider_bullets"),
                "reputation": summary_dict.get("reputation"),
            },
            enrichment_risk=summary_model.overall_risk,
            prior_feedback=prior,
        )
        digest = json.dumps(
            {
                "bullets": summary_model.provider_bullets[:15],
                "risk": summary_model.overall_risk,
                "triage_hints": summary_model.triage_hints[:12],
                "searxng": _searxng_digest_slice(summary_model, settings, alert, note=None),
            },
            separators=(",", ":"),
            default=str,
        )
        ctx = TriageContext(alert=alert, enrichment_digest=digest, triage=result)
        enrich_risk = float(summary_model.overall_risk)

    memory.upsert_alert_context(
        alert_id=alert.id,
        hostname=alert.agent_name,
        severity=result.severity,
        summary=result.summary,
        triage_json=result.model_dump_json(),
        rule_name=alert.rule_name,
        classification=result.classification,
        fp_probability=float(result.false_positive_probability),
        enrichment_risk=enrich_risk,
    )
    if persist_correlation:
        correlate_after_triage(ctx, memory)

    if session_metrics is not None:
        session_metrics.record_enrich_triage(alert, triage=result, ctx=ctx)

    return result, ctx


def siem_at_or_above_investigation_floor(*, floor: str, alert_severity: str) -> bool:
    """True when SIEM/rule severity is high enough to spend TI + LLM budget."""
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    need = order.get(floor.lower().strip(), 1)
    got = order.get((alert_severity or "medium").lower().strip(), 1)
    return got >= need
