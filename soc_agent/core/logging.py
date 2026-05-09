"""Structured logging with redaction of secrets and high-entropy tokens."""

from __future__ import annotations

import logging
import re
import sys
from typing import Any

_REDACT_KEYS = re.compile(
    r"(api[_-]?key|token|password|secret|authorization|bearer|jwt)",
    re.I,
)
_HEX_OR_JWT = re.compile(r"\b[A-Fa-f0-9]{32,}\b|\beyJ[\w\-_=]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


def _sanitize_string(s: str) -> str:
    """Remove suspicious substrings suitable for SIEM ingestion logs."""
    s = _HEX_OR_JWT.sub("[REDACTED]", s)
    return s


class RedactingFormatter(logging.Formatter):
    """Formatter that masks common secret patterns in log messages."""

    def format(self, record: logging.LogRecord) -> str:
        if isinstance(record.msg, str):
            record.msg = _sanitize_string(record.msg)
        if record.args:
            record.args = tuple(
                _sanitize_string(a) if isinstance(a, str) else a for a in record.args
            )
        return super().format(record)


def setup_logging(level: str = "INFO") -> logging.Logger:
    root = logging.getLogger("soc_agent")
    if root.handlers:
        return root
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"),
    )
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    return root


def safe_log_kv(logger: logging.Logger, prefix: str, data: dict[str, Any]) -> None:
    """Log key-values with sensitive keys stripped."""
    redacted = {}
    for k, v in data.items():
        if _REDACT_KEYS.search(k):
            redacted[k] = "[REDACTED]"
        elif isinstance(v, str):
            redacted[k] = _sanitize_string(v)
        else:
            redacted[k] = v
    logger.info("%s %s", prefix, redacted)
