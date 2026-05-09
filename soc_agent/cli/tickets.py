"""`soc-agent ticket` — create/update incidents in SIRPNexus."""

from __future__ import annotations

from typing import Annotated

import json

import typer
from rich.console import Console
from rich.syntax import Syntax

from soc_agent.cli import asyncio_run
from soc_agent.config import load_settings
from soc_agent.core.exceptions import SIRPNexusError
from soc_agent.enrichment.aggregator import EnrichmentAggregator
from soc_agent.llm.factory import create_llm_chat_client
from soc_agent.memory.repository import MemoryRepository
from soc_agent.siem import get_alert_source
from soc_agent.ticketing import get_ticketing_client
from soc_agent.workflows.alert_pipeline import enrich_and_triage
from soc_agent.workflows.ticket_workflow import ticket_from_alert

ticket_app = typer.Typer(help="Incident tickets (SIRP / case adapter)", no_args_is_help=True)


@ticket_app.command("get")
def ticket_get(
    case_id: Annotated[str, typer.Argument(help="Case UUID")],
) -> None:
    asyncio_run(_get_case(case_id))


@ticket_app.command("sync")
def ticket_sync(
    case_id: Annotated[str, typer.Argument(help="Case UUID")],
    alert_id: Annotated[
        str | None,
        typer.Option("--alert", help="optional source alert id for lineage in local cache"),
    ] = None,
) -> None:
    asyncio_run(_sync_case(case_id, alert_id))


@ticket_app.command("create")
def ticket_create(
    alert_ref: Annotated[str, typer.Option("--alert", help="Source alert document id")],
) -> None:
    asyncio_run(_create(alert_ref))


@ticket_app.command("add-task")
def ticket_add_task(
    case_id: Annotated[str, typer.Argument(help="Case UUID")],
    title: Annotated[str, typer.Option("--title", "-t", help="Task title")] = "Investigasi",
    assigned_to: Annotated[str, typer.Option(help="Assignee username or empty")] = "",
) -> None:
    asyncio_run(_add_task(case_id, title, assigned_to))


@ticket_app.command("update")
def ticket_update(case_id: Annotated[str, typer.Argument()]) -> None:
    asyncio_run(_stub_update(case_id))


async def _get_case(case_id: str) -> None:
    console = Console()
    settings = load_settings()
    sirp = get_ticketing_client(settings)
    if sirp is None:
        console.print(
            "[yellow]No ticketing client — set SOC_TICKETING_PLATFORM=sirpnexus and SIRPNEXUS_JWT[/yellow]",
        )
        return
    try:
        payload = await sirp.get_case(case_id)
    except SIRPNexusError as e:
        console.print(f"[red]{e.message}[/red]")
        if e.details:
            console.print(f"[dim]{e.details}[/dim]")
        return
    console.print(Syntax(json.dumps(payload, indent=2, default=str), "json"))


async def _sync_case(case_id: str, alert_id: str | None) -> None:
    console = Console()
    settings = load_settings()
    memory = MemoryRepository(settings)
    sirp = get_ticketing_client(settings)
    if sirp is None:
        memory.close()
        console.print(
            "[yellow]No ticketing client — set SOC_TICKETING_PLATFORM=sirpnexus and SIRPNEXUS_JWT[/yellow]",
        )
        return
    try:
        payload = await sirp.get_case(case_id)
    except SIRPNexusError as e:
        memory.close()
        console.print(f"[red]{e.message}[/red]")
        if e.details:
            console.print(f"[dim]{e.details}[/dim]")
        return
    memory.upsert_sirp_case_snapshot(
        case_id=case_id,
        payload_json=json.dumps(payload, default=str),
        source_alert_id=alert_id,
    )
    memory.close()
    console.print(f"[green]cached case[/green] {case_id} → {settings.database_path} (sirp_case_sync)")


async def _create(alert_id: str) -> None:
    console = Console()
    settings = load_settings()
    memory = MemoryRepository(settings)
    siem = get_alert_source(settings)
    alert = await siem.get_alert(alert_id)
    if alert is None:
        console.print(f"[red]alert {alert_id} not found[/red]")
        memory.close()
        return
    sirp = get_ticketing_client(settings)
    if sirp is None:
        console.print(
            "[red]Ticketing disabled or unauthenticated — "
            "SOC_TICKETING_PLATFORM=sirpnexus and SIRPNEXUS_JWT required[/red]",
        )
        memory.close()
        return

    agg = EnrichmentAggregator(settings, memory)
    llm_chat = create_llm_chat_client(settings)
    te = TriageEngine(llm_chat)

    _, ctx = await enrich_and_triage(
        alert=alert,
        settings=settings,
        agg=agg,
        triage_engine=te,
        memory=memory,
        llm=llm_chat,
    )

    payload = await ticket_from_alert(sirp, ctx)
    console.print(Syntax(json.dumps(payload, indent=2), "json"))
    memory.close()


async def _add_task(case_id: str, title: str, assigned_to: str) -> None:
    console = Console()
    settings = load_settings()
    sirp = get_ticketing_client(settings)
    if sirp is None:
        console.print(
            "[yellow]No ticketing client — set SOC_TICKETING_PLATFORM=sirpnexus and SIRPNEXUS_JWT[/yellow]",
        )
        return
    try:
        payload = await sirp.add_case_task(case_id, title=title, assigned_to=assigned_to)
    except SIRPNexusError as e:
        console.print(f"[red]{e.message}[/red]")
        if e.details:
            console.print(f"[dim]{e.details}[/dim]")
        return
    console.print(Syntax(json.dumps(payload, indent=2), "json"))


async def _stub_update(case_id: str) -> None:
    Console().print(f"[yellow]ticket update scaffolding for case {case_id} (TODO SOAR)[/yellow]")
