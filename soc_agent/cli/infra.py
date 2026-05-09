"""Optional infra helpers (Compose-backed services)."""

from __future__ import annotations

from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from soc_agent.config import load_settings
from soc_agent.infra.searxng_compose import compose_down_searxng, compose_up_searxng

infra_app = typer.Typer(help="Bootstrap local helper stacks (Docker Compose).", no_args_is_help=True)


@infra_app.command("searxng-up")
def infra_searxng_up() -> None:
    """Bring up bundled SearXNG via ``docker compose up -d``."""
    settings = load_settings()
    console = Console()
    ok, msg = compose_up_searxng(settings)
    console.print(
        Panel(
            Text(msg, overflow="fold"),
            title="searxng compose",
            border_style="cyan" if ok else "yellow",
        ),
    )
    raise typer.Exit(code=0 if ok else 1)


@infra_app.command("searxng-down")
def infra_searxng_down(
    volumes: Annotated[bool, typer.Option(help="docker compose down -v")] = False,
) -> None:
    """Stop bundled SearXNG stack."""
    settings = load_settings()
    console = Console()
    ok, msg = compose_down_searxng(settings, remove_volumes=volumes)
    console.print(
        Panel(
            Text(msg, overflow="fold"),
            title="searxng compose down",
            border_style="cyan" if ok else "yellow",
        ),
    )
    raise typer.Exit(code=0 if ok else 1)
