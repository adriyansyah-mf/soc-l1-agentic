"""Select SIEM connector from settings."""

from __future__ import annotations

from soc_agent.config.settings import Settings, SiemConnector
from soc_agent.siem.opensearch_client import OpenSearchSiemClient
from soc_agent.siem.protocol import AlertSource
from soc_agent.wazuh.client import WazuhClient


def get_alert_source(settings: Settings) -> AlertSource:
    """
    Factory for alert ingestion.

    - ``SOC_SIEM_CONNECTOR=wazuh`` (default): :class:`soc_agent.wazuh.client.WazuhClient`
      (indexer / manager_events / mock per ``WAZUH_BACKEND``).
    - ``SOC_SIEM_CONNECTOR=opensearch``: generic OpenSearch/Elasticsearch ``_search``
      (``SIEM_*`` env, optional ECS profile).
    """
    if settings.siem_connector == SiemConnector.opensearch:
        return OpenSearchSiemClient(settings)
    return WazuhClient(settings)
