"""Select ticketing / SIRP adapter from settings."""

from __future__ import annotations

from soc_agent.config.settings import Settings, TicketingPlatform
from soc_agent.core.exceptions import ConfigurationError
from soc_agent.sirpnexus.client import SIRPNexusClient
from soc_agent.ticketing.protocol import TicketingClient


def _sirpnexus_token_ok(settings: Settings) -> bool:
    if settings.sirpnexus_jwt is None:
        return False
    return bool(settings.sirpnexus_jwt.get_secret_value().strip())


def get_ticketing_client(settings: Settings) -> TicketingClient | None:
    """
    Return a case-management client or ``None`` if ticketing is disabled / not authenticated.

    - ``SOC_TICKETING_PLATFORM=sirpnexus``: requires ``SIRPNEXUS_JWT`` (and ``SIRPNEXUS_URL``).
    - ``SOC_TICKETING_PLATFORM=none``: no outbound ticketing.
    """
    plat = settings.ticketing_platform
    if plat == TicketingPlatform.none:
        return None
    if plat == TicketingPlatform.sirpnexus:
        if not _sirpnexus_token_ok(settings):
            return None
        return SIRPNexusClient(settings)
    raise ConfigurationError(f"Unsupported SOC_TICKETING_PLATFORM: {plat!r}")
