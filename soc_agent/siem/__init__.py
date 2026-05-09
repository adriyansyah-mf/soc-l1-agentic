"""SIEM-agnostic alert sources."""

from soc_agent.siem.factory import get_alert_source
from soc_agent.siem.protocol import AlertSource

__all__ = ["AlertSource", "get_alert_source"]
