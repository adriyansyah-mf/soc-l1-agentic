"""Counters for a single watch/operator run (not persisted)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from soc_agent.models.alerts import NormalizedAlert
from soc_agent.triage.workflows import TriageContext


@dataclass
class SessionRunMetrics:
    """Accumulated only for long-running CLI loops (watch, operator)."""

    alerts_new_processed: int = 0
    full_triage_count: int = 0
    deep_investigation_skipped_count: int = 0
    siem_poll_failures: int = 0
    pipeline_exceptions: int = 0
    operator_cycles: int = 0
    operator_idle_cycles: int = 0
    dedupe_merge_events: int = 0
    ticket_opened: int = 0
    ticket_skipped_policy: int = 0
    ticket_errors: int = 0
    triage_severity_counts: dict[str, int] = field(default_factory=dict)
    _rule_rows: dict[str, dict[str, Any]] = field(default_factory=dict)

    def record_enrich_triage(
        self,
        alert: NormalizedAlert,
        *,
        triage: Any,
        ctx: TriageContext,
    ) -> None:
        self.alerts_new_processed += 1
        if ctx.deep_investigation_skipped:
            self.deep_investigation_skipped_count += 1
        else:
            self.full_triage_count += 1
        sev = (getattr(triage, "severity", None) or "medium")
        if isinstance(sev, str):
            k = sev.lower().strip()
            self.triage_severity_counts[k] = self.triage_severity_counts.get(k, 0) + 1
        rid = str(alert.rule_id or "unknown")
        row = self._rule_rows.setdefault(
            rid,
            {"n": 0, "fp_sum": 0.0, "name": str(alert.rule_name or ""), "stub": 0},
        )
        row["n"] = row["n"] + 1
        row["fp_sum"] = float(row["fp_sum"]) + float(
            getattr(triage, "false_positive_probability", 0.0) or 0.0,
        )
        if ctx.deep_investigation_skipped:
            row["stub"] = row["stub"] + 1
        else:
            row["n_deep"] = int(row.get("n_deep") or 0) + 1
            row["fp_deep_sum"] = float(row.get("fp_deep_sum") or 0.0) + float(
                getattr(triage, "false_positive_probability", 0.0) or 0.0,
            )
        if alert.rule_name and not row.get("name"):
            row["name"] = str(alert.rule_name)

    def record_siem_failure(self) -> None:
        self.siem_poll_failures += 1

    def record_pipeline_exception(self) -> None:
        self.pipeline_exceptions += 1

    def record_operator_cycle(self, *, idle: bool) -> None:
        self.operator_cycles += 1
        if idle:
            self.operator_idle_cycles += 1

    def record_dedupe_merge(self, dup_count: int) -> None:
        if dup_count > 1:
            self.dedupe_merge_events += 1

    def record_ticket_outcome(self, *, opened: bool, policy_skip: bool, error: bool) -> None:
        if error:
            self.ticket_errors += 1
        elif opened:
            self.ticket_opened += 1
        elif policy_skip:
            self.ticket_skipped_policy += 1

    def rule_stats_for_advice(self) -> list[tuple[str, str, int, float, int, int, float]]:
        """rule_id, rule_name, n_total, avg_fp_all, stub_count, n_deep, avg_fp_deep"""
        out: list[tuple[str, str, int, float, int, int, float]] = []
        for rid, row in self._rule_rows.items():
            n = int(row["n"])
            if n <= 0:
                continue
            avg_fp = float(row["fp_sum"]) / n
            name = str(row.get("name") or "")
            stub = int(row.get("stub") or 0)
            n_deep = int(row.get("n_deep") or 0)
            avg_deep = (
                float(row["fp_deep_sum"]) / n_deep
                if n_deep > 0
                else 0.0
            )
            out.append((rid, name, n, avg_fp, stub, n_deep, avg_deep))
        out.sort(key=lambda x: -x[2])
        return out
