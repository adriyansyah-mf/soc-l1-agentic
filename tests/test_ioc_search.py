"""IOC → OpenSearch query helpers."""

import pytest

from soc_agent.core.exceptions import IocSearchError
from soc_agent.models.iocs import IOCType
from soc_agent.siem.ioc_search import build_ioc_search_body, normalize_and_classify


def test_normalize_ipv4() -> None:
    v, t = normalize_and_classify(" 203.0.113.50 ")
    assert v == "203.0.113.50"
    assert t == IOCType.ipv4


def test_normalize_hash_md5() -> None:
    h = "d41d8cd98f00b204e9800998ecf8427e"
    v, t = normalize_and_classify(h.upper())
    assert v == h
    assert t == IOCType.hash_md5


def test_reject_wildcard() -> None:
    with pytest.raises(IocSearchError):
        normalize_and_classify("10.*.0.1")


def test_build_ioc_query_has_time_and_should() -> None:
    from datetime import UTC, datetime

    body = build_ioc_search_body(
        document_profile="wazuh",
        timestamp_field="@timestamp",
        ioc_type=IOCType.ipv4,
        value="10.0.0.1",
        time_from=datetime(2025, 1, 1, tzinfo=UTC),
        time_to=datetime(2025, 1, 2, tzinfo=UTC),
        size=10,
        include_full_log=True,
    )
    assert body["size"] == 10
    q = body["query"]["bool"]["must"]
    assert len(q) == 2
    assert "range" in q[0]
    assert "bool" in q[1]
    assert q[1]["bool"]["minimum_should_match"] == 1
    assert len(q[1]["bool"]["should"]) >= 1


async def test_wazuh_mock_search_ioc_matches_srcip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    from soc_agent.config.settings import Settings, WazuhBackend
    from soc_agent.wazuh.client import WazuhClient

    c = WazuhClient(Settings(wazuh_backend=WazuhBackend.mock))
    hits = await c.search_alerts_by_ioc(ioc="203.0.113.50", size=20)
    assert len(hits) >= 1
    assert hits[0].srcip == "203.0.113.50"
