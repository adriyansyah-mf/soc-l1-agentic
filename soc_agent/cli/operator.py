"""`soc-agent operator` — autopilot desk mimicking analyst tool flow."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Annotated

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

from soc_agent.cli import asyncio_run
from soc_agent.config import load_settings
from soc_agent.core.error_report import format_operator_exception_detail
from soc_agent.core.exceptions import SiemAPIError
from soc_agent.llm.factory import create_llm_chat_client
from soc_agent.memory.repository import MemoryRepository
from soc_agent.enrichment.aggregator import EnrichmentAggregator
from soc_agent.siem import get_alert_source
from soc_agent.triage.engine import TriageEngine
from soc_agent.ticketing import get_ticketing_client
from soc_agent.workflows.alert_pipeline import enrich_and_triage, siem_at_or_above_investigation_floor
from soc_agent.workflows.queue import dedupe_partition
from soc_agent.workflows.operator_workflow import (
    narrator_blurb,
    resolve_operator_auto_ticket,
    summarize_correlation_memory,
    ticket_policy_gate,
)
from soc_agent.workflows.ticket_workflow import ticket_from_alert
from soc_agent.session.metrics import SessionRunMetrics
from soc_agent.session.render import print_session_advice


def _enrichment_line_is_searx_meta(b: object) -> bool:
    s = str(b).lower()
    return s.startswith("searxng:") or s.startswith("searxng_page:")


operator_app = typer.Typer(
    name="operator",
    help="Full-auto SOC desk playbook (ingest, TI, memory, LLM triage, optional ticket).",
    invoke_without_command=True,
    rich_markup_mode="rich",
    no_args_is_help=False,
)


def _parse_ticket_policy(value: str | None) -> bool | None:
    if value is None or value.strip().lower() in {"inherit", "env"}:
        return None
    v = value.strip().lower()
    if v in {"enable", "on", "true", "yes"}:
        return True
    if v in {"disable", "off", "false", "no"}:
        return False
    raise typer.BadParameter("use inherit | enable | disable")


def _parse_optional_severity_tier(name: str, value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    v = value.strip().lower()
    if v not in {"low", "medium", "high", "critical"}:
        raise typer.BadParameter(f"{name} must be low|medium|high|critical")
    return v


@operator_app.callback()
def operator_desk_callback(
    ctx: typer.Context,
    once: Annotated[bool, typer.Option("--once", help="Single poll cycle then exit")] = False,
    narrate: Annotated[
        bool,
        typer.Option("--narrate", help="LLM one-liner per alert (+ SOC_OPERATOR_NARRATE_LLM)"),
    ] = False,
    interval: Annotated[
        float | None,
        typer.Option("--interval", help="Poll seconds (default SOC_POLL_INTERVAL_SECONDS)"),
    ] = None,
    ticket_policy: Annotated[
        str | None,
        typer.Option(
            "--ticket-policy",
            help="inherit|enable|disable — override SOC_OPERATOR_AUTO_TICKET",
        ),
    ] = None,
    min_severity: Annotated[
        str | None,
        typer.Option("--min-severity", help="Tier for auto-case policy"),
    ] = None,
    enrich_floor: Annotated[
        str | None,
        typer.Option(
            "--enrich-floor",
            help="SIEM severity floor for TI+LLM (low|medium|high|critical; default env)",
        ),
    ] = None,
    max_fp: Annotated[float | None, typer.Option("--max-fp", help="FP cap")] = None,
    no_ticket: Annotated[bool, typer.Option("--no-ticket", help="Never open cases")] = False,
    ticket_always: Annotated[
        bool,
        typer.Option("--ticket-always", help="Bypass policy thresholds"),
    ] = False,
    dedupe: Annotated[
        bool,
        typer.Option(
            "--dedupe",
            help="Merge new alerts with same host+rule in one cycle; process newest only",
        ),
    ] = False,
) -> None:
    """Hands-free playbook: same tools a human analyst would drive, scripted."""
    if ctx.invoked_subcommand is not None:
        return
    auto_override = _parse_ticket_policy(ticket_policy) if ticket_policy else None
    ef = _parse_optional_severity_tier("--enrich-floor", enrich_floor)
    asyncio_run(
        operator_loop(
            once=once,
            narrate_cli=narrate,
            interval=interval,
            auto_ticket_override=auto_override,
            min_severity=min_severity,
            enrich_floor_override=ef,
            max_fp=max_fp,
            no_ticket=no_ticket,
            ticket_always=ticket_always,
            dedupe=dedupe,
        ),
    )


async def operator_loop(
    *,
    once: bool,
    narrate_cli: bool,
    interval: float | None,
    auto_ticket_override: bool | None,
    min_severity: str | None,
    enrich_floor_override: str | None,
    max_fp: float | None,
    no_ticket: bool,
    ticket_always: bool,
    dedupe: bool,
) -> None:
    console = Console()
    settings = load_settings()
    metrics = SessionRunMetrics()
    poll_s = interval if interval is not None else settings.poll_interval_seconds
    batch = settings.operator_alert_batch_size
    do_narrate = narrate_cli or settings.operator_enable_narration
    escalate = resolve_operator_auto_ticket(settings, cli_auto_ticket=auto_ticket_override)

    mem = MemoryRepository(settings)
    siem = get_alert_source(settings)
    agg = EnrichmentAggregator(settings, mem)
    llm = create_llm_chat_client(settings)
    te = TriageEngine(llm)
    sirp = get_ticketing_client(settings)

    seen: set[str] = set()
    if settings.operator_prefetch_seen > 0:
        seed = await siem.list_alerts(size=min(settings.operator_prefetch_seen, 500))
        for row in seed:
            seen.add(row.id)

    console.rule("[bold magenta]SOC Operator desk[/bold magenta]")
    ef = (enrich_floor_override or settings.operator_enrich_min_severity).lower()
    console.print(
        f"[dim]{datetime.now(tz=UTC).isoformat()} batch<={batch} poll~{poll_s:.1f}s "
        f"escalate={escalate} narrate={do_narrate} enrich_floor={ef} "
        f"llm_backend={settings.llm_backend.value} dedupe={dedupe}[/dim]",
    )

    if settings.searxng_compose_auto:
        from soc_agent.infra.searxng_compose import compose_up_searxng

        sx_ok, sx_msg = compose_up_searxng(settings)
        console.print(
            Panel(
                Text(sx_msg, overflow="fold"),
                title=("SearXNG compose (auto)" if sx_ok else "SearXNG compose (auto) warning"),
                border_style="cyan" if sx_ok else "yellow",
            ),
        )

    try:
        k = 0
        try:
            while True:
                k += 1
                console.rule(datetime.now(tz=UTC).strftime("%H:%M:%SZ cycle ") + str(k))

                try:
                    queue = await siem.list_alerts(size=batch)
                except SiemAPIError as exc:
                    metrics.record_siem_failure()
                    metrics.record_operator_cycle(idle=True)
                    console.print(f"[red]SIEM FAIL[/red] {exc.message} {exc.details or ''}".strip())
                    if once:
                        break
                    await asyncio.sleep(max(10.0, poll_s))
                    continue

                fresh = [a for a in queue if a.id not in seen]
                if not fresh:
                    console.print("  idle (no new alert ids)")
                    metrics.record_operator_cycle(idle=True)
                    if once:
                        break
                    await asyncio.sleep(max(5.0, poll_s))
                    continue

                if dedupe:
                    batches = dedupe_partition(fresh)
                else:
                    batches = [(a, 1, [a.id]) for a in fresh]

                for alert_row, dup_count, member_ids in batches:
                    for i in member_ids:
                        seen.add(i)
                    if dup_count > 1:
                        metrics.record_dedupe_merge(dup_count)
                        console.print(
                            f"  [dim]dedupe[/dim] merged {dup_count} alerts (host+rule) "
                            f"→ case [cyan]{alert_row.id}[/cyan]",
                        )
                    await _human_style_case(
                        console,
                        settings=settings,
                        alert_row=alert_row,
                        memory=mem,
                        agg=agg,
                        te=te,
                        llm=llm,
                        sirp=sirp,
                        escalate_allowed=escalate,
                        do_narrate=do_narrate,
                        min_severity=min_severity,
                        enrich_floor_override=enrich_floor_override,
                        max_fp=max_fp,
                        no_ticket=no_ticket,
                        ticket_always=ticket_always,
                        dup_count=dup_count,
                        session_metrics=metrics,
                    )

                metrics.record_operator_cycle(idle=False)

                if once:
                    break
                await asyncio.sleep(max(5.0, poll_s))
        except KeyboardInterrupt:
            console.print("\n[yellow]operator interrupted[/yellow]")
    finally:
        print_session_advice(console, metrics, settings)
        mem.close()

    console.print("[green]operator stopped[/green]")


async def _human_style_case(
    console: Console,
    *,
    settings,
    alert_row,
    memory,
    agg,
    te,
    llm,
    sirp,
    escalate_allowed: bool,
    do_narrate: bool,
    min_severity: str | None,
    enrich_floor_override: str | None,
    max_fp: float | None,
    no_ticket: bool,
    ticket_always: bool,
    dup_count: int = 1,
    session_metrics: SessionRunMetrics | None = None,
) -> None:
    palette = {"low": "green", "medium": "yellow", "high": "red", "critical": "magenta"}
    col = palette.get(alert_row.severity.lower(), "white")

    dup_note = f" [dim](+{dup_count - 1} dup ids merged this cycle)[/dim]" if dup_count > 1 else ""
    console.print(f"\n[underline]CASE[/underline] [cyan]{alert_row.id}[/cyan]{dup_note}")
    console.print(
        f"  (1/6) [bold]Ingest[/bold] [{col}]{alert_row.severity.upper()}[/] "
        f"`{alert_row.rule_name or '?'}` host={alert_row.agent_name or '?'} src={alert_row.srcip or 'n/a'}",
    )

    memo = summarize_correlation_memory(memory, hostname=alert_row.agent_name, srcip=alert_row.srcip or None)
    console.print(
        ("  (2/6) [bold]SOC memory[/bold] " + " · ".join(memo))
        if memo
        else "  (2/6) [bold]SOC memory[/bold] (cold)",
    )

    tier_floor = (enrich_floor_override or settings.operator_enrich_min_severity).lower()
    run_deep = siem_at_or_above_investigation_floor(
        floor=tier_floor,
        alert_severity=alert_row.severity,
    )

    try:
        triage_out, ctx = await enrich_and_triage(
            alert=alert_row,
            settings=settings,
            agg=agg,
            triage_engine=te,
            memory=memory,
            persist_correlation=True,
            skip_llm=not run_deep,
            enrich_tier_floor=tier_floor,
            llm=llm,
            session_metrics=session_metrics,
        )
    except Exception as exc:  # noqa: BLE001
        if session_metrics is not None:
            session_metrics.record_pipeline_exception()
        detail = format_operator_exception_detail(exc, log_level=settings.log_level)
        console.print(
            Panel(
                Text(detail, overflow="fold"),
                title="[bold red]pipeline[/]",
                border_style="red",
                subtitle=f"case {alert_row.id}",
            ),
        )
        return

    try:
        blob = json.loads(ctx.enrichment_digest)
    except json.JSONDecodeError:
        blob = {}
    bl = blob.get("bullets")
    bl = bl if isinstance(bl, list) else []

    if ctx.deep_investigation_skipped:
        console.print(
            f"  (3/6) [bold]TI fusion[/bold] [dim]skipped — SIEM tier below `{tier_floor}`[/]",
        )
        console.print(
            "  (4/6) [bold]LLM triage[/bold] [dim]skipped — deterministic noise-control stub[/]",
        )
    else:
        console.print(
            f"  (3/6) [bold]Enrichment[/bold] risk={blob.get('risk')} "
            f"ti_bullets={len([b for b in bl if not _enrichment_line_is_searx_meta(b)])}",
        )
        sx = blob.get("searxng") if isinstance(blob.get("searxng"), dict) else {}
        configured = bool(sx.get("configured"))
        sev_ok = bool(sx.get("severity_gate_ok"))
        if configured and sev_ok:
            snip = sx.get("snippets") or []
            hints = sx.get("hints") or []
            if snip:
                console.print(
                    f"       [cyan]Web meta-search (SearXNG)[/cyan] "
                    f"snippets={len(snip)} (see below)",
                )
                console.print(Syntax(json.dumps(snip, indent=2, ensure_ascii=False), "json"))
            elif hints:
                console.print(
                    f"       [cyan]Web meta-search (SearXNG)[/cyan] ran — "
                    + " \n       ".join(str(h) for h in hints[:5]),
                )
            else:
                console.print(
                    "       [dim]Web meta-search (SearXNG)[/dim] eligible but no snippet rows "
                    "(empty results, skipped, or query too short — check triage_hints in digest).",
                )
        elif configured and not sev_ok:
            console.print(
                f"       [dim]SearXNG[/dim] configured but alert severity below "
                f"`{settings.searxng_min_alert_severity}` gate",
            )
        else:
            console.print(
                "       [dim]SearXNG[/dim] off — set SEARXNG_URL + SEARXNG_ENRICH_ALERTS=true",
            )
        if sx.get("note"):
            console.print(f"       [dim]digest.note[/dim]={sx.get('note')}")

        ti_only = [b for b in bl if not _enrichment_line_is_searx_meta(b)]
        if ti_only:
            console.print(f"       [bold]Threat intel / context bullets[/bold] ({len(ti_only)})")
            console.print(Syntax(json.dumps(ti_only[:12], indent=2, ensure_ascii=False), "json"))

        other_hints = blob.get("triage_hints") or []
        other_hints = [h for h in other_hints if isinstance(h, str)]
        sx_kw = ("meta-search", "web search", "searxng")
        non_sx_hints = [h for h in other_hints if not any(k in h.lower() for k in sx_kw)]
        if non_sx_hints:
            console.print("       [dim]Other triage_hints[/dim]")
            for h in non_sx_hints[:6]:
                console.print(f"       · {h}")

        console.print(
            "  (4/6) [bold]LLM triage[/bold] "
            f"{triage_out.classification} {triage_out.severity.upper()} "
            f"conf={triage_out.confidence:.2f} FP={triage_out.false_positive_probability:.2f} "
            f"mitre={','.join(triage_out.mitre_attack)}",
        )
    recap = "**Summary**\n" + triage_out.summary.strip() + "\n\n**Actions**\n"
    recap += "\n".join(f"- {x}" for x in triage_out.recommended_actions[:12])
    console.print(Panel(Markdown(recap), title="finding", border_style="cyan"))

    gate = ticket_policy_gate(
        settings,
        triage_out,
        min_severity=min_severity,
        max_fp_probability=max_fp,
        no_ticket=no_ticket,
        ticket_always=ticket_always,
    )
    console.print(f"  (5/6) [bold]policy[/bold] {gate.rationale}")

    if do_narrate and not ctx.deep_investigation_skipped:
        try:
            voice = await narrator_blurb(
                llm,
                alert=alert_row,
                triage=triage_out,
                enrichment_digest=ctx.enrichment_digest[:3500],
            )
            console.print(Panel(voice.strip(), title="voice", border_style="magenta"))
        except Exception as exc:  # noqa: BLE001
            detail = format_operator_exception_detail(exc, log_level=settings.log_level)
            console.print("  [yellow]narrate skip[/yellow]")
            console.print(
                Panel(
                    Text(detail, overflow="fold"),
                    title="[yellow]narrator[/]",
                    border_style="yellow",
                ),
            )

    if escalate_allowed and gate.open_ticket:
        ticketing_ready = sirp is not None
        mode = settings.ticketing_platform.value
        console.print(
            f"  (6/6) [bold]ticket[/bold] platform={mode} ready={'ok' if ticketing_ready else 'no'}",
        )
        if ticketing_ready:
            try:
                out = await ticket_from_alert(sirp, ctx)
                console.print(Syntax(json.dumps(out, indent=2, default=str)[:2600], "json"))
                if session_metrics is not None:
                    session_metrics.record_ticket_outcome(
                        opened=True,
                        policy_skip=False,
                        error=False,
                    )
            except Exception as exc:  # noqa: BLE001
                detail = format_operator_exception_detail(exc, log_level=settings.log_level)
                console.print("  [red]ticket err[/red]")
                if session_metrics is not None:
                    session_metrics.record_ticket_outcome(
                        opened=False,
                        policy_skip=False,
                        error=True,
                    )
                console.print(
                    Panel(
                        Text(detail, overflow="fold"),
                        title="[red]ticket[/]",
                        border_style="red",
                    ),
                )
        else:
            console.print("  [yellow]skipped[/yellow]")
    elif escalate_allowed and not gate.open_ticket:
        console.print("  (6/6) [bold]ticket[/bold] gated")
        if session_metrics is not None:
            session_metrics.record_ticket_outcome(opened=False, policy_skip=True, error=False)
    else:
        console.print("  (6/6) [bold]ticket[/bold] off (SOC_OPERATOR_AUTO_TICKET/--ticket-policy)")
