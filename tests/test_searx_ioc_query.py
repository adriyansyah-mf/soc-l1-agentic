"""SearXNG query construction from extracted IOCs."""

from soc_agent.enrichment.aggregator import (
    _searx_alert_query_text,
    _searx_ioc_query_terms,
    _searx_query_from_iocs,
)
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.models.iocs import IOC, IOCType


def test_ioc_terms_order_hash_before_public_ip() -> None:
    iocs = [
        IOC(type=IOCType.ipv4, value="1.1.1.1"),
        IOC(type=IOCType.hash_sha256, value="a" * 64),
    ]
    terms = _searx_ioc_query_terms(iocs)
    assert terms[0] == "a" * 64
    assert "1.1.1.1" in terms


def test_private_ip_skipped_for_search() -> None:
    iocs = [IOC(type=IOCType.ipv4, value="10.0.0.1")]
    assert _searx_ioc_query_terms(iocs) == []


def test_url_yields_hostname() -> None:
    iocs = [IOC(type=IOCType.url, value="https://evil.example/malware.exe")]
    assert _searx_ioc_query_terms(iocs) == ["evil.example"]


def test_query_from_iocs_appends_rule_name() -> None:
    iocs = [IOC(type=IOCType.domain, value="bad.test")]
    alert = NormalizedAlert(id="1", rule_name="Suspicious DNS", severity="high")
    q = _searx_query_from_iocs(iocs, alert, max_chars=200)
    assert "bad.test" in q
    assert "Suspicious DNS" in q


def test_fallback_when_no_usable_iocs() -> None:
    iocs = [IOC(type=IOCType.ipv4, value="192.168.1.1")]
    alert = NormalizedAlert(
        id="1",
        rule_name="SSH brute",
        description="many fails",
        severity="high",
    )
    assert _searx_query_from_iocs(iocs, alert, max_chars=200) == ""
    assert "SSH brute" in _searx_alert_query_text(alert)
