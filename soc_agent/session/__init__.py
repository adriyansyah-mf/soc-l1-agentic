"""Per-run session metrics and exit advice (watch / operator)."""

from soc_agent.session.advisor import render_session_advice_lines
from soc_agent.session.metrics import SessionRunMetrics
from soc_agent.session.render import print_session_advice

__all__ = ["SessionRunMetrics", "render_session_advice_lines", "print_session_advice"]
