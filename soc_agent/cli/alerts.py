"""`soc-agent alerts` commands."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from soc_agent.cli import asyncio_run
from soc_agent.config import load_settings
from soc_agent.core.exceptions import IocSearchError
from soc_agent.siem import get_alert_source
from soc_agent.workflows.queue import prioritized_alerts

alerts_app = typer.Typer(help="Pull normalized alerts from the configured SIEM", no_args_is_help=False)


@alerts_app.callback(invoke_without_command=True)
def alerts_root(
    ctx: typer.Context,
    severity: Annotated[str | None, typer.Option(help="minimum severity (low|medium|high|critical)")] = None,
    rule: Annotated[str | None, typer.Option("--rule", help="filter rule id")] = None,
    host: Annotated[str | None, typer.Option("--host", help="agent name filter")] = None,
    since_minutes: Annotated[int | None, typer.Option("--since-minutes")] = None,
    dedupe: Annotated[bool, typer.Option(help="merge same host+rule in this window; sort by severity & dup count")] = False,
) -> None:
    if ctx.invoked_subcommand is not None:
        return
    asyncio_run(
        _list_async(
            severity=severity,
            rule_id=rule,
            host=host,
            since_minutes=since_minutes,
            dedupe=dedupe,
        ),
    )


async def _list_async(
    *,
    severity: str | None,
    rule_id: str | None,
    host: str | None,
    since_minutes: int | None,
    dedupe: bool,
) -> None:
    console = Console()
    settings = load_settings()
    siem = get_alert_source(settings)
    time_from: datetime | None = None
    if since_minutes:
        time_from = datetime.now(tz=UTC) - timedelta(minutes=since_minutes)
    items = await siem.list_alerts(
        severity_min=severity,
        rule_id=rule_id,
        hostname=host,
        time_from=time_from,
    )

    rows = prioritized_alerts(items, dedupe=dedupe)
    title = "NORMALIZED ALERTS"
    if dedupe:
        title += " (deduped host+rule)"
    tbl = Table(title=title, expand=True)
    cols = ["ID", "Time", "Sev", "Rule", "Host", "SRC", "Brief"]
    if dedupe:
        cols.insert(1, "Dups")
    for col in cols:
        tbl.add_column(col, overflow="fold")
    for a, dup in rows:
        rvals = [
            a.id,
            a.display_ts(),
            a.severity.upper(),
            str(a.rule_name or ""),
            str(a.agent_name or ""),
            str(a.srcip or ""),
            (a.description or "")[:120],
        ]
        if dedupe:
            rvals.insert(1, str(dup))
        tbl.add_row(*rvals)
    console.print(tbl)


@alerts_app.command("ioc")
def alerts_search_ioc(
    value: Annotated[str, typer.Argument(help="IPv4/IPv6, MD5/SHA1/SHA256 hex, or hostname/domain")],
    since_hours: Annotated[
        float | None,
        typer.Option("--since-hours", help="Lookback window (default: SIEM_IOC_SEARCH_LOOKBACK_HOURS)"),
    ] = None,
    limit: Annotated[
        int | None,
        typer.Option("--limit", help="Max hits (capped by SIEM_IOC_SEARCH_MAX_SIZE)"),
    ] = None,
    no_full_log: Annotated[
        bool,
        typer.Option(
            "--no-full-log",
            help="Omit match_phrase on full_log/message (lighter, may miss IOC-only-in-text hits)",
        ),
    ] = False,
) -> None:
    asyncio_run(_ioc_async(value, since_hours=since_hours, limit=limit, no_full_log=no_full_log))


async def _ioc_async(
    value: str,
    *,
    since_hours: float | None,
    limit: int | None,
    no_full_log: bool,
) -> None:
    console = Console()
    settings = load_settings()
    siem = get_alert_source(settings)
    time_from: datetime | None = None
    if since_hours is not None:
        time_from = datetime.now(tz=UTC) - timedelta(hours=since_hours)
    try:
        items = await siem.search_alerts_by_ioc(
            ioc=value,
            time_from=time_from,
            size=limit,
            include_full_log=not no_full_log,
        )
    except IocSearchError as exc:
        console.print(f"[red]{exc.message}[/red]")
        raise typer.Exit(code=2) from exc

    tbl = Table(title=f"ALERTS MATCHING IOC ({len(items)} hits)", expand=True)
    for col in ("ID", "Time", "Sev", "Rule", "Host", "SRC", "Brief"):
        tbl.add_column(col, overflow="fold")
    for a in items:
        tbl.add_row(
            a.id,
            a.display_ts(),
            a.severity.upper(),
            str(a.rule_name or ""),
            str(a.agent_name or ""),
            str(a.srcip or ""),
            (a.description or "")[:120],
        )
    console.print(tbl)
