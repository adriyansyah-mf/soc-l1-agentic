"""Optional Docker Compose lifecycle for bundled SearXNG stack."""

from __future__ import annotations

import subprocess
from pathlib import Path

from soc_agent.config.settings import Settings


def _infra_repo_root() -> Path | None:
    soc_pkg_dir = Path(__file__).resolve().parent.parent  # .../soc_agent
    root = soc_pkg_dir.parent
    return root if (root / "pyproject.toml").is_file() and (root / "soc_agent").is_dir() else None


def resolve_searxng_compose_path(settings: Settings) -> Path | None:
    if settings.searxng_compose_path:
        p = Path(settings.searxng_compose_path).expanduser().resolve()
        return p if p.is_file() else None
    root = _infra_repo_root()
    if root is None:
        return None
    cand = root / "extras" / "searxng" / "docker-compose.yml"
    return cand if cand.is_file() else None


def compose_up_searxng(settings: Settings) -> tuple[bool, str]:
    """
    Runs ``docker compose -f … up -d``.
    Returns (success, human message).
    """
    compose = resolve_searxng_compose_path(settings)
    if compose is None:
        return False, "SearXNG compose file not found (set SOC_AGENT_SEARXNG_COMPOSE)"

    cwd = compose.parent.resolve()
    args = ["docker", "compose", "-f", str(compose), "up", "-d"]
    try:
        proc = subprocess.run(args, cwd=str(cwd), capture_output=True, text=True, timeout=180)
    except FileNotFoundError:
        return False, "`docker` not found on PATH"
    except subprocess.TimeoutExpired:
        return False, "`docker compose` timed out"
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    out = "\n".join(x for x in (stdout, stderr) if x)
    if proc.returncode == 0:
        return True, out or "`docker compose up -d` ok"
    return False, out or f"exit {proc.returncode}"


def compose_down_searxng(settings: Settings, *, remove_volumes: bool = False) -> tuple[bool, str]:
    compose = resolve_searxng_compose_path(settings)
    if compose is None:
        return False, "SearXNG compose file not found (set SOC_AGENT_SEARXNG_COMPOSE)"

    cwd = compose.parent.resolve()
    args = ["docker", "compose", "-f", str(compose), "down"]
    if remove_volumes:
        args.append("-v")
    try:
        proc = subprocess.run(args, cwd=str(cwd), capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        return False, "`docker` not found on PATH"
    except subprocess.TimeoutExpired:
        return False, "`docker compose down` timed out"
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    out = "\n".join(x for x in (stdout, stderr) if x)
    if proc.returncode == 0:
        return True, out or "`docker compose down` ok"
    return False, out or f"exit {proc.returncode}"
