"""Deterministic scoring helpers combining enrichment + rule context."""

from __future__ import annotations

from soc_agent.enrichment.models import EnrichmentSummary
from soc_agent.models.alerts import NormalizedAlert


def heuristic_base_severity(alert: NormalizedAlert) -> int:
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    return order.get(alert.severity.lower(), 1)


def enrichment_adjustment(summary: EnrichmentSummary) -> int:
    if summary.overall_risk >= 0.75:
        return 2
    if summary.overall_risk >= 0.45:
        return 1
    return 0
