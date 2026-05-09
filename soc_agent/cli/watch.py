"""`soc-agent watch` realtime polling."""

from __future__ import annotations

import asyncio

from rich.console import Console
from rich.live import Live

from soc_agent.cli import asyncio_run as run
from soc_agent.config import load_settings
from soc_agent.llm.factory import create_llm_chat_client
from soc_agent.memory.repository import MemoryRepository
from soc_agent.enrichment.aggregator import EnrichmentAggregator
from soc_agent.triage.engine import TriageEngine
from soc_agent.siem import get_alert_source
from soc_agent.ticketing import get_ticketing_client
from soc_agent.workflows.alert_pipeline import enrich_and_triage, siem_at_or_above_investigation_floor
from soc_agent.workflows.operator_workflow import ticket_policy_gate
from soc_agent.workflows.ticket_workflow import ticket_from_alert


def watch_console() -> None:
    run(watch())


async def watch() -> None:
    console = Console()
    settings = load_settings()
    seen: set[str] = set()

    mem = MemoryRepository(settings)
    siem = get_alert_source(settings)
    agg = EnrichmentAggregator(settings, mem)
    llm_chat = create_llm_chat_client(settings)
    te = TriageEngine(llm_chat)
    sirp = get_ticketing_client(settings) if settings.auto_ticket_on_watch else None

    for a in await siem.list_alerts(size=100):
        seen.add(a.id)

    layout_text = ""

    console.print("[green]SOC watch armed — CTRL+C stops[/green]")
    console.print(
        f"polling every {settings.poll_interval_seconds:.0f}s • auto-ticket="
        f"{settings.auto_ticket_on_watch}\n",
        style="dim",
    )

    try:
        with Live(console=console, refresh_per_second=0.5, transient=False) as live:
            while True:
                new_lines: list[str] = []
                alerts = await siem.list_alerts(size=30)
                for a in alerts:
                    if a.id in seen:
                        continue
                    seen.add(a.id)
                    severity_color = {
                        "low": "green",
                        "medium": "yellow",
                        "high": "red",
                        "critical": "magenta",
                    }.get(a.severity, "white")
                    hdr = (
                        f"[{severity_color}]{a.severity.upper()}[/] "
                        f"[bold]{a.rule_name}[/] [{a.id}] — {a.agent_name or '?'} ({a.srcip or 'n/a'})"
                    )
                    new_lines.append(hdr)
                    tier_floor = settings.operator_enrich_min_severity
                    run_deep = siem_at_or_above_investigation_floor(
                        floor=tier_floor,
                        alert_severity=a.severity,
                    )
                    triage, ctx = await enrich_and_triage(
                        alert=a,
                        settings=settings,
                        agg=agg,
                        triage_engine=te,
                        memory=mem,
                        persist_correlation=True,
                        skip_llm=not run_deep,
                        enrich_tier_floor=tier_floor,
                        llm=llm_chat,
                    )
                    if ctx.deep_investigation_skipped:
                        new_lines.append(
                            f"  ↳ SKIP TI/LLM (SIEM<{tier_floor}) stub={triage.classification}",
                        )
                    else:
                        new_lines.append(
                            f"  ↳ TRIAGE {triage.severity.upper()} MITRE={','.join(triage.mitre_attack)} "
                            f"FP~{triage.false_positive_probability:.2f}",
                        )
                    if settings.auto_ticket_on_watch and sirp is not None:
                        gate = ticket_policy_gate(
                            settings,
                            triage,
                            min_severity=None,
                            max_fp_probability=None,
                            no_ticket=False,
                            ticket_always=False,
                        )
                        if gate.open_ticket:
                            ticket = await ticket_from_alert(sirp, ctx)
                            new_lines.append(f"  ↳ AUTO-TICKET created: {ticket}")
                        else:
                            new_lines.append(f"  ↳ AUTO-TICKET skipped: {gate.rationale}")
                if new_lines:
                    chunk = "\n".join(new_lines)
                    layout_text = (chunk + "\n" + layout_text)[:12000]
                    live.update(layout_text, refresh=True)
                await asyncio.sleep(max(5.0, settings.poll_interval_seconds))
    finally:
        mem.close()
