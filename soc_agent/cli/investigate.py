"""`soc-agent investigate` scaffolding."""

from __future__ import annotations

from typing import Annotated

import json

import typer
from rich.console import Console

from soc_agent.cli import asyncio_run
from soc_agent.config import load_settings
from soc_agent.llm.factory import create_llm_chat_client
from soc_agent.memory.repository import MemoryRepository
from soc_agent.siem import get_alert_source
from soc_agent.workflows.investigation_workflow import host_investigation_context

investigate_app = typer.Typer(help="Pivot investigations", no_args_is_help=False)


@investigate_app.command("host")
def investigate_host(hostname: Annotated[str, typer.Argument(help="Host / agent name from SIEM")]) -> None:
    asyncio_run(_host(hostname))


async def _host(hostname: str) -> None:
    console = Console()
    settings = load_settings()
    mem = MemoryRepository(settings)
    siem = get_alert_source(settings)
    bundle = await host_investigation_context(memory=mem, siem=siem, hostname=hostname)
    mem.close()
    console.rule(f"investigation dossier • {hostname}")
    console.print_json(data=bundle)

    llm = create_llm_chat_client(settings)
    system_msg = (
        "You are a SOC investigator. Summarize the host dossier strictly as JSON with keys: "
        "`summary` (str), `suspicion_score` (float 0-1), `next_steps` ([str]). Output JSON only."
    )
    try:
        out = await llm.generate(
            system=system_msg,
            user=json.dumps(bundle, default=str)[:14000],
            format_json=True,
            stream=False,
        )
        console.rule("LLM host synopsis")
        console.print_json(data=json.loads(out))
    except Exception as exc:  # noqa: BLE001
        console.print(f"[yellow]LLM synopsis skipped: {exc}[/yellow]")
