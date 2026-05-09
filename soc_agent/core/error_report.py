"""Human-readable exception reports for CLI (pipeline, ticketing, narrator)."""

from __future__ import annotations

import os
import traceback


def pipeline_tracebacks_enabled(log_level: str) -> bool:
    """Verbose traceback when DEBUG or SOC_OPERATOR_PIPELINE_TRACEBACK is truthy."""
    if (log_level or "").strip().upper() == "DEBUG":
        return True
    raw = os.environ.get("SOC_OPERATOR_PIPELINE_TRACEBACK", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _soc_details(exc: BaseException) -> str | None:
    d = getattr(exc, "details", None)
    return d.strip() if isinstance(d, str) and d.strip() else None


def format_operator_exception_detail(
    exc: BaseException,
    *,
    log_level: str = "INFO",
    traceback_tail_lines: int = 48,
    indent: str = "    ",
) -> str:
    """
    Lines: ``ExceptionType``: message → optional ``SOCAgentError.details``
    → ``__cause__`` chain → optional traceback tail.
    """
    lines: list[str] = []

    cls_name = type(exc).__name__
    msg_part = str(exc).strip()
    primary = msg_part if msg_part else repr(exc)
    lines.append(f"{cls_name}: {primary}")
    if cls_name in {"ConnectTimeout", "ReadTimeout", "WriteTimeout", "PoolTimeout"}:
        lines.append(
            "hint: upstream HTTP dial/read timed out (LLM Gemini/Ollama, threat-intel HTTPS, GeoIP…). "
            "Verify URL/host reachability from this machine and consider raising timeout env vars.",
        )
    det = _soc_details(exc)
    if det:
        lines.append(f"details: {det}")

    visited: set[int] = set()
    depth: BaseException = exc
    hops = 0
    while hops < 8:
        cause = getattr(depth, "__cause__", None)
        if cause is None or id(cause) in visited:
            break
        visited.add(id(cause))
        lines.append(f"caused by {type(cause).__name__}: {str(cause).strip() or repr(cause)}")
        cd = _soc_details(cause)
        if cd:
            lines.append(f"  ↑ details: {cd}")
        depth = cause
        hops += 1

    if pipeline_tracebacks_enabled(log_level):
        tb = getattr(exc, "__traceback__", None)
        lines.append("")
        lines.append("traceback:")
        if tb is None:
            lines.append(f"{indent}(no traceback frame)")
        else:
            block = "".join(traceback.format_exception(type(exc), exc, tb)).rstrip("\n")
            tb_lines = block.splitlines()
            if len(tb_lines) > traceback_tail_lines:
                kept = traceback_tail_lines
                omitted = len(tb_lines) - kept
                tb_lines = [f"... ({omitted} higher frames omitted)", *tb_lines[-kept:]]
            lines.extend((f"{indent}{ln}" if ln.strip() else "") for ln in tb_lines)

    return "\n".join(lines)
