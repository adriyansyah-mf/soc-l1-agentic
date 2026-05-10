"""Rich panel for session exit advice."""

from __future__ import annotations

from rich.console import Console, Group
from rich.markdown import Markdown
from rich.panel import Panel

from soc_agent.config.settings import Settings
from soc_agent.session.advisor import render_session_advice_lines
from soc_agent.session.metrics import SessionRunMetrics


def print_session_advice(console: Console, metrics: SessionRunMetrics, settings: Settings) -> None:
    if not settings.session_advice_on_exit:
        return
    lines = render_session_advice_lines(metrics, settings)
    body = Group(*[Markdown(line) for line in lines])
    console.print()
    console.print(
        Panel(
            body,
            title="[bold cyan]Saran akhir sesi[/] [dim](heuristik, bukan keputusan otomatis)[/]",
            border_style="cyan",
        ),
    )
