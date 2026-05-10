"""Session exit advisor heuristics."""

from unittest.mock import MagicMock

from soc_agent.config.settings import Settings
from soc_agent.session.advisor import render_session_advice_lines
from soc_agent.session.metrics import SessionRunMetrics


def test_advice_empty_session() -> None:
    m = SessionRunMetrics()
    s = MagicMock(spec=Settings)
    s.operator_enrich_min_severity = "medium"
    s.auto_ticket_on_watch = False
    lines = render_session_advice_lines(m, s)
    assert len(lines) == 1
    assert "Tidak ada aktivitas" in lines[0]


def test_advice_siem_failures() -> None:
    m = SessionRunMetrics()
    m.siem_poll_failures = 2
    m.operator_cycles = 1
    s = MagicMock(spec=Settings)
    s.operator_enrich_min_severity = "medium"
    s.auto_ticket_on_watch = False
    lines = render_session_advice_lines(m, s)
    assert any("SIEM" in x for x in lines)


def test_advice_high_fp_rule() -> None:
    m = SessionRunMetrics()
    m.alerts_new_processed = 10
    m.operator_cycles = 3
    m._rule_rows["5710"] = {
        "n": 5,
        "fp_sum": 3.0,
        "name": "Bruteforce",
        "stub": 0,
        "n_deep": 5,
        "fp_deep_sum": 3.5,
    }
    s = MagicMock(spec=Settings)
    s.operator_enrich_min_severity = "medium"
    s.auto_ticket_on_watch = False
    lines = render_session_advice_lines(m, s)
    assert any("Tuning rule" in x for x in lines)
