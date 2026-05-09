"""Investigation tier gate + stub pipeline."""

from unittest.mock import AsyncMock, MagicMock

from soc_agent.models.alerts import NormalizedAlert
from soc_agent.workflows.alert_pipeline import enrich_and_triage, siem_at_or_above_investigation_floor


def test_siem_investigation_floor_medium():
    assert siem_at_or_above_investigation_floor(floor="medium", alert_severity="low") is False
    assert siem_at_or_above_investigation_floor(floor="medium", alert_severity="LOW") is False
    assert siem_at_or_above_investigation_floor(floor="medium", alert_severity="medium") is True


def test_siem_investigation_floor_low_means_all_alert_tiers():
    assert siem_at_or_above_investigation_floor(floor="low", alert_severity="low") is True


async def test_skip_llm_never_calls_enrich_or_llm():
    alert = NormalizedAlert(
        id="x1",
        severity="low",
        rule_name="noise",
        agent_name="h1",
    )
    settings = MagicMock(operator_enrich_min_severity="medium")
    mem = MagicMock()
    mem.close = MagicMock()
    agg = MagicMock()
    agg.enrich_alert = AsyncMock(side_effect=AssertionError("enrich_alert must not run"))
    te = MagicMock()
    te.triage_alert = AsyncMock(side_effect=AssertionError("LLM must not run"))

    triage, ctx = await enrich_and_triage(
        alert=alert,
        settings=settings,  # type: ignore[arg-type]
        agg=agg,  # type: ignore[arg-type]
        triage_engine=te,  # type: ignore[arg-type]
        memory=mem,  # type: ignore[arg-type]
        skip_llm=True,
        enrich_tier_floor="medium",
    )

    assert ctx.deep_investigation_skipped is True
    assert triage.classification == "tier_skipped_informational"
    assert triage.severity == "low"
