"""SIEM factory and ECS parser smoke tests."""

from soc_agent.config.settings import Settings, WazuhBackend
from soc_agent.siem.factory import get_alert_source
from soc_agent.ticketing.factory import get_ticketing_client
from soc_agent.wazuh.client import WazuhClient
from soc_agent.wazuh.parser import parse_ecs_source


def test_default_alert_source_is_wazuh_client(monkeypatch) -> None:
    monkeypatch.delenv("SOC_SIEM_CONNECTOR", raising=False)
    s = Settings(wazuh_backend=WazuhBackend.mock)
    src = get_alert_source(s)
    assert isinstance(src, WazuhClient)


def test_opensearch_connector_factory(monkeypatch) -> None:
    monkeypatch.setenv("SOC_SIEM_CONNECTOR", "opensearch")
    monkeypatch.setenv("SIEM_OPENSEARCH_URL", "https://127.0.0.1:9200")
    s = Settings()
    src = get_alert_source(s)
    assert type(src).__name__ == "OpenSearchSiemClient"


def test_ticketing_none_returns_no_client(monkeypatch) -> None:
    monkeypatch.setenv("SOC_TICKETING_PLATFORM", "none")
    s = Settings()
    assert get_ticketing_client(s) is None


def test_ticketing_sirpnexus_without_jwt(monkeypatch) -> None:
    monkeypatch.delenv("SIRPNEXUS_JWT", raising=False)
    monkeypatch.setenv("SOC_TICKETING_PLATFORM", "sirpnexus")
    s = Settings(SIRPNEXUS_JWT="")
    assert get_ticketing_client(s) is None


def test_parse_ecs_minimal() -> None:
    doc = {
        "@timestamp": "2024-01-01T12:00:00+00:00",
        "host": {"name": "srv-01"},
        "source": {"ip": "198.51.100.1"},
        "rule": {"id": "x-900", "name": "Test detection"},
        "message": "hello",
    }
    a = parse_ecs_source("doc-1", doc)
    assert a.id == "doc-1"
    assert a.agent_name == "srv-01"
    assert a.srcip == "198.51.100.1"
    assert a.rule_name == "Test detection"
