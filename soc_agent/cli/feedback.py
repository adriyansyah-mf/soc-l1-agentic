"""Record analyst labels so triage prompts can reuse them as soft priors."""

from __future__ import annotations

import json
import sys
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from soc_agent.cli import asyncio_run
from soc_agent.config import load_settings
from soc_agent.memory.repository import MemoryRepository, rule_key_from_alert
from soc_agent.siem import get_alert_source

feedback_app = typer.Typer(
    help="Close the loop: store tp/fp/benign labels → injected into LLM triage as hints",
    no_args_is_help=True,
)


def _normalize_verdict(raw: str) -> str:
    v = raw.strip().lower().replace(" ", "_")
    aliases = {
        "true_positive": "tp",
        "truepositive": "tp",
        "false_positive": "fp",
        "falsepositive": "fp",
    }
    return aliases.get(v, v)


@feedback_app.command("add")
def feedback_add(
    alert_id: Annotated[str, typer.Argument(help="SIEM alert document id")],
    verdict: Annotated[str, typer.Argument(help="tp | fp | benign | inconclusive")],
    note: Annotated[str | None, typer.Option("--note", "-n")] = None,
    ai_classification: Annotated[
        str | None,
        typer.Option("--ai-classification", help="Model class when triaged; default from local DB"),
    ] = None,
    rule_key: Annotated[
        str | None,
        typer.Option("--rule-key", help="Bucket key if alert doc is gone (e.g. rule name)"),
    ] = None,
) -> None:
    asyncio_run(_add_feedback(alert_id, verdict, note, ai_classification, rule_key))


async def _add_feedback(
    alert_id: str,
    verdict: str,
    note: str | None,
    ai_classification: str | None,
    rule_key_opt: str | None,
) -> None:
    console = Console()
    settings = load_settings()
    mem = MemoryRepository(settings)
    v = _normalize_verdict(verdict)
    if v not in {"tp", "fp", "benign", "inconclusive"}:
        console.print(f"[red]verdict must be tp|fp|benign|inconclusive (got {verdict!r})[/red]")
        mem.close()
        raise typer.Exit(2)
    siem = get_alert_source(settings)
    alert = await siem.get_alert(alert_id)
    if alert is not None:
        rk = (rule_key_opt or "").strip().lower()[:240] or rule_key_from_alert(alert)
        ai = ai_classification or mem.last_triage_classification_for_alert(alert_id)
    else:
        if not (rule_key_opt or "").strip():
            console.print(
                "[red]alert not found — pass --rule-key with the normalized rule name (or id:id…) [/red]",
            )
            mem.close()
            raise typer.Exit(2)
        rk = rule_key_opt.strip().lower()[:240]
        ai = ai_classification
    try:
        row_id = mem.append_analyst_feedback(
            alert_id=alert_id,
            rule_key=rk,
            verdict=v,
            note=note,
            ai_classification=ai,
        )
    except ValueError as e:
        mem.close()
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(2) from e
    mem.close()
    console.print(f"[green]feedback #{row_id}[/green] rule_key={rk!r} verdict={v}")


@feedback_app.command("list")
def feedback_list(
    limit: Annotated[int, typer.Option("--limit", min=1, max=500)] = 25,
) -> None:
    settings = load_settings()
    mem = MemoryRepository(settings)
    rows = mem.list_feedback(limit=limit)
    mem.close()
    console = Console()
    if not rows:
        console.print("(no feedback yet)")
        return
    tbl = Table(title="Analyst feedback (newest first)", expand=True)
    for c in ("id", "when", "alert_id", "rule_key", "verdict", "prior_ai", "note"):
        tbl.add_column(c, overflow="fold")
    for r in rows:
        _id, ts, aid, rk, ai_cls, ver, n = r
        tbl.add_row(str(_id), ts, aid, rk, ver, ai_cls or "", (n or "")[:120])
    console.print(tbl)


@feedback_app.command("export")
def feedback_export(
    limit: Annotated[int, typer.Option("--limit", min=1, max=100_000)] = 10_000,
    output: Annotated[str | None, typer.Option("--output", "-o")] = None,
) -> None:
    settings = load_settings()
    mem = MemoryRepository(settings)
    rows = mem.list_feedback(limit=limit)
    mem.close()
    lines = []
    for r in rows:
        _id, ts, aid, rk, ai_cls, ver, n = r
        lines.append(
            json.dumps(
                {
                    "id": _id,
                    "created_at": ts,
                    "alert_id": aid,
                    "rule_key": rk,
                    "ai_classification": ai_cls,
                    "verdict": ver,
                    "note": n,
                },
                ensure_ascii=False,
            ),
        )
    blob = "\n".join(lines) + ("\n" if lines else "")
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(blob)
    else:
        sys.stdout.write(blob)
