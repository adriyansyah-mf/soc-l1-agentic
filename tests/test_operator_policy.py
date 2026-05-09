"""Operator policy helpers."""

from types import SimpleNamespace

from soc_agent.llm.schemas import TriageResultSchema
from soc_agent.workflows.operator_workflow import resolve_operator_auto_ticket, ticket_policy_gate


def _t(sev: str, fp: float, classification: str = "unit") -> TriageResultSchema:
    return TriageResultSchema(
        classification=classification,
        severity=sev,
        confidence=0.8,
        false_positive_probability=fp,
        mitre_attack=["T1110"],
        summary="s",
        recommended_actions=["a"],
        reasoning="r",
    )


def test_ticket_policy_denies_ai_false_positive_classification():
    settings = SimpleNamespace(operator_ticket_min_severity="high", operator_ticket_max_fp_probability=0.52)
    d = ticket_policy_gate(
        settings,  # type: ignore[arg-type]
        _t("high", 0.1, classification="false_positive"),
        min_severity=None,
        max_fp_probability=None,
        no_ticket=False,
        ticket_always=False,
    )
    assert d.open_ticket is False
    assert "false positive" in d.rationale.lower() or "benign" in d.rationale.lower()


def test_ticket_policy_denies_below_tier():
    settings = SimpleNamespace(operator_ticket_min_severity="high", operator_ticket_max_fp_probability=0.52)
    d = ticket_policy_gate(
        settings,  # type: ignore[arg-type]
        _t("medium", 0.05),
        min_severity=None,
        max_fp_probability=None,
        no_ticket=False,
        ticket_always=False,
    )
    assert d.open_ticket is False


def test_ticket_policy_allows_when_matched():
    settings = SimpleNamespace(operator_ticket_min_severity="high", operator_ticket_max_fp_probability=0.52)
    d = ticket_policy_gate(
        settings,  # type: ignore[arg-type]
        _t("high", 0.05),
        min_severity=None,
        max_fp_probability=None,
        no_ticket=False,
        ticket_always=False,
    )
    assert d.open_ticket is True


def test_resolve_ticket_cli_overrides_namespace():
    class S:
        operator_auto_ticket = False
        auto_ticket_on_watch = True

    assert resolve_operator_auto_ticket(S(), cli_auto_ticket=False) is False
    assert resolve_operator_auto_ticket(S(), cli_auto_ticket=True) is True
    assert resolve_operator_auto_ticket(S(), cli_auto_ticket=None) is True
