"""Case / SIRP integrations."""

from soc_agent.ticketing.factory import get_ticketing_client
from soc_agent.ticketing.protocol import TicketingClient

__all__ = ["TicketingClient", "get_ticketing_client"]
