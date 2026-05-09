"""SIRPNexus client path helpers."""

from types import SimpleNamespace

from soc_agent.sirpnexus.client import _gateway_path


def test_escalate_path_with_prefix():
    s = SimpleNamespace(sirpnexus_alerts_api_prefix="sirp-api")
    assert _gateway_path(s, "alerts", "alerts", "abc123", "escalate") == (
        "/sirp-api/alerts/alerts/abc123/escalate"
    )


def test_escalate_path_without_prefix():
    s = SimpleNamespace(sirpnexus_alerts_api_prefix="")
    assert _gateway_path(s, "alerts", "alerts", "xyz", "escalate") == "/alerts/alerts/xyz/escalate"


def test_cases_create_ui_path():
    s = SimpleNamespace(sirpnexus_alerts_api_prefix="sirp-api")
    assert _gateway_path(s, "cases", "cases") == "/sirp-api/cases/cases"


def test_escalate_path_nested_prefix():
    s = SimpleNamespace(sirpnexus_alerts_api_prefix="api/v2/sirp")
    assert (
        _gateway_path(s, "alerts", "alerts", "id1", "escalate")
        == "/api/v2/sirp/alerts/alerts/id1/escalate"
    )


def test_case_tasks_path_with_prefix():
    s = SimpleNamespace(sirpnexus_alerts_api_prefix="sirp-api")
    cid = "098359e3-a16d-4ecb-85fb-8bdf5f0f8754"
    assert _gateway_path(s, "cases", "cases", cid, "tasks") == (
        f"/sirp-api/cases/cases/{cid}/tasks"
    )


def test_case_get_path_with_prefix():
    s = SimpleNamespace(sirpnexus_alerts_api_prefix="sirp-api")
    cid = "abc"
    assert _gateway_path(s, "cases", "cases", cid) == f"/sirp-api/cases/cases/{cid}"
