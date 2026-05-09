"""Summaries and exports from local SOC memory (`SOC_AGENT_DB`)."""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from io import StringIO
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from soc_agent.config import load_settings
from soc_agent.memory.repository import MemoryRepository

report_app = typer.Typer(
    help="Rollups from triage history stored in SQLite (investigations + correlations)",
    no_args_is_help=True,
)


def _since_iso(days: int) -> str:
    return (datetime.now(tz=UTC) - timedelta(days=days)).isoformat()


@report_app.command("summary")
def report_summary(
    days: Annotated[int, typer.Option("--days", min=1, max=366)] = 7,
) -> None:
    settings = load_settings()
    mem = MemoryRepository(settings)
    since = _since_iso(days)
    rows = mem.investigations_since(since_iso=since)
    corr = mem.correlation_counts_since(since_iso=since)
    mem.close()

    console = Console()
    console.print(f"[bold]SOC operational report[/bold] — last {days} day(s) — DB `{settings.database_path}`")

    tbl = Table(title=f"Triage rows (n={len(rows)})", expand=True)
    for c in ("Metric", "Value"):
        tbl.add_column(c)
    by_class = Counter()
    rules = Counter()
    fp_vals: list[float] = []
    risk_vals: list[float] = []
    for row in rows:
        _aid, _ts, _sum, rule_name, classification, fp_prob, enrich_risk, _tj = row
        if classification:
            by_class[classification] += 1
        if rule_name:
            rules[str(rule_name)] += 1
        if fp_prob is not None:
            fp_vals.append(float(fp_prob))
        if enrich_risk is not None:
            risk_vals.append(float(enrich_risk))

    tbl.add_row("Unique classifications", str(len(by_class)))
    tbl.add_row("Rows with rule_name", str(sum(1 for r in rows if r[3])))
    if fp_vals:
        tbl.add_row("Mean FP probability (model)", f"{sum(fp_vals) / len(fp_vals):.3f}")
    if risk_vals:
        tbl.add_row("Mean enrichment risk", f"{sum(risk_vals) / len(risk_vals):.3f}")
    console.print(tbl)

    if by_class:
        ct = Table(title="Top classifications", expand=True)
        ct.add_column("classification")
        ct.add_column("count")
        for name, count in by_class.most_common(12):
            ct.add_row(name, str(count))
        console.print(ct)

    if rules:
        rt = Table(title="Top rules (from stored triage)", expand=True)
        rt.add_column("rule_name")
        rt.add_column("count")
        for name, count in rules.most_common(12):
            rt.add_row(name[:80], str(count))
        console.print(rt)

    if corr:
        kt = Table(title="Correlation events by kind", expand=True)
        kt.add_column("kind")
        kt.add_column("count")
        for kind, count in corr[:15]:
            kt.add_row(kind, str(count))
        console.print(kt)


@report_app.command("export")
def report_export(
    days: Annotated[int, typer.Option("--days", min=1, max=366)] = 7,
    fmt: Annotated[str, typer.Option("--format", help="json or csv")] = "json",
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="file path; default stdout"),
    ] = None,
) -> None:
    settings = load_settings()
    mem = MemoryRepository(settings)
    since = _since_iso(days)
    rows = mem.investigations_since(since_iso=since)
    mem.close()

    records = []
    for row in rows:
        alert_id, created_at, summary, rule_name, classification, fp_prob, enrich_risk, triage_json = row
        records.append(
            {
                "alert_id": alert_id,
                "created_at": created_at,
                "summary": (summary or "")[:2000],
                "rule_name": rule_name,
                "classification": classification,
                "fp_probability": fp_prob,
                "enrichment_risk": enrich_risk,
            },
        )
    payload = {"window_days": days, "since_iso": since, "rows": records}
    text: str
    if fmt.strip().lower() == "csv":
        buf = StringIO()
        if not records:
            w = csv.DictWriter(buf, fieldnames=["alert_id", "created_at", "classification"])
            w.writeheader()
        else:
            w = csv.DictWriter(buf, fieldnames=list(records[0].keys()))
            w.writeheader()
            for r in records:
                w.writerow(r)
        text = buf.getvalue()
    else:
        text = json.dumps(payload, indent=2, default=str)

    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text + "\n")
