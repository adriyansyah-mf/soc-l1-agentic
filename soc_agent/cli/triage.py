"""`soc-agent triage` — IOC enrichment + LLM triage (Ollama / Gemini / Groq)."""

from __future__ import annotations

from typing import Annotated

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from soc_agent.cli import asyncio_run
from soc_agent.config import load_settings
from soc_agent.enrichment.aggregator import EnrichmentAggregator
from soc_agent.llm.factory import create_llm_chat_client
from soc_agent.core.logging import setup_logging
from soc_agent.memory.repository import MemoryRepository
from soc_agent.triage.engine import TriageEngine
from soc_agent.siem import get_alert_source
from soc_agent.workflows.alert_pipeline import enrich_and_triage


def triage_cli(
    alert_id: Annotated[str, typer.Argument(help="SIEM alert document id")],
    skip_enrichment: Annotated[bool, typer.Option(help="Skip external TI lookups")] = False,
) -> None:
    asyncio_run(_triage_async(alert_id=alert_id, skip_enrichment=skip_enrichment))


async def _triage_async(*, alert_id: str, skip_enrichment: bool) -> None:
    console = Console()
    setup_logging()
    settings = load_settings()
    memory = MemoryRepository(settings)
    siem = get_alert_source(settings)
    alert = await siem.get_alert(alert_id)
    if alert is None:
        console.print(f"[red]alert {alert_id} not found[/red]")
        return
    agg = EnrichmentAggregator(settings, memory)
    llm_chat = create_llm_chat_client(settings)
    te = TriageEngine(llm_chat)

    result, ctx = await enrich_and_triage(
        alert=alert,
        settings=settings,
        agg=agg,
        triage_engine=te,
        memory=memory,
        skip_external_enrichment=skip_enrichment,
        llm=llm_chat,
    )
    memory.close()
    _panel(console, alert_id, result.model_dump(mode="json"))
    _playbook_panel(console, result.classification)


def _playbook_panel(console: Console, classification: str) -> None:
    from soc_agent.playbooks import format_playbook_for_case, resolve_l1_playbook

    pb = resolve_l1_playbook(classification)
    body = format_playbook_for_case(pb)
    console.print(
        Panel(
            body,
            title=f"L1 playbook · {pb.slug}",
            border_style="dim",
            expand=False,
        ),
    )


def _panel(console: Console, alert_id: str, data: dict) -> None:
    sev = str(data.get("severity", "?")).upper()
    fp = float(data.get("false_positive_probability", 0))
    txt = Markdown(
        "\n".join(
            [
                f"**classification:** {data.get('classification')}",
                f"**summary:** {data.get('summary')}",
                f"**MITRE:** {', '.join(data.get('mitre_attack') or [])}",
                "**recommended_actions:**",
                *[f"- {x}" for x in (data.get("recommended_actions") or [])],
            ],
        ),
    )
    panel = Panel(
        txt,
        title=f"ALERT TRIAGE RESULT ({alert_id})",
        subtitle=f"Severity {sev} | conf {float(data.get('confidence', 0)):.2f} | FP est {fp:.2f}",
        expand=False,
        border_style="cyan",
    )
    console.print(panel)
