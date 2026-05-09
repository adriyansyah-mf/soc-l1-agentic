"""Typer entrypoint for the SOC Analyst L1 CLI."""

from __future__ import annotations

import json
from typing import Annotated

import typer
from rich.syntax import Syntax

from soc_agent import __version__
from soc_agent.cli import asyncio_run
from soc_agent.cli.alerts import alerts_app
from soc_agent.cli.investigate import investigate_app
from soc_agent.cli.feedback import feedback_app
from soc_agent.cli.report import report_app
from soc_agent.cli.tickets import ticket_app
from soc_agent.cli.triage import triage_cli
from soc_agent.cli.watch import watch_console
from soc_agent.cli.operator import operator_app
from soc_agent.cli.infra import infra_app
from soc_agent.config import load_settings
from soc_agent.core.logging import setup_logging
from soc_agent.siem import get_alert_source

app = typer.Typer(
    name="soc-agent",
    help=(
        "[bold cyan]SOC Analyst L1 assistant[/bold cyan] "
        "(SIEM connector • LLM • TI/SearXNG • SQLite • ticketing adapter)"
    ),
    rich_markup_mode="rich",
    no_args_is_help=True,
)


@app.callback()
def global_options(
    log_level: Annotated[
        str | None,
        typer.Option("--log-level", help="Python logging level (INFO default)"),
    ] = None,
) -> None:
    if log_level:
        setup_logging(log_level.upper())


@app.command(hidden=True)
def version() -> None:
    typer.echo(f"soc-agent {__version__}")


app.add_typer(alerts_app, name="alerts")
app.add_typer(investigate_app, name="investigate")
app.add_typer(ticket_app, name="ticket")
app.add_typer(operator_app, name="operator")
app.add_typer(infra_app, name="infra")
app.add_typer(report_app, name="report")
app.add_typer(feedback_app, name="feedback")


@app.command(name="alert")
def alert_detail(
    alert_id: Annotated[str, typer.Argument()],
    *,
    plain_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    asyncio_run(show_alert(alert_id, plain_json))


async def show_alert(alert_id: str, plain_json: bool) -> None:
    settings = load_settings()
    src = get_alert_source(settings)
    alert_obj = await src.get_alert(alert_id)
    if alert_obj is None:
        typer.secho(f"alert `{alert_id}` not found", fg=typer.colors.RED)
        raise typer.Exit(code=2)
    data = alert_obj.model_dump(mode="json")
    if plain_json:
        typer.echo(json.dumps(data, indent=2, default=str))
        return
    from rich.console import Console

    console = Console()
    console.print(Syntax(json.dumps(data, indent=2), "json"))


@app.command(name="triage")
def triage_command(
    alert_id: Annotated[str, typer.Argument()],
    skip_enrichment: Annotated[bool, typer.Option(help="skip external TI")] = False,
) -> None:
    triage_cli(alert_id, skip_enrichment)


@app.command(name="watch")
def watch_command() -> None:
    """Poll Wazuh live, enrich, triage automatically."""
    watch_console()


def main() -> None:
    app()


if __name__ == "__main__":
    app()
