"""SIRPNexus case task POST."""

import json

import pytest
import respx
from httpx import Response

from soc_agent.config.settings import Settings
from soc_agent.sirpnexus.client import SIRPNexusClient
from soc_agent.workflows.ticket_workflow import _case_initial_task_titles


@pytest.mark.asyncio
@respx.mock
async def test_add_case_task_posts_json_body(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.setenv("SIRPNEXUS_URL", "http://gateway.test")
    monkeypatch.setenv("SIRPNEXUS_JWT", "x")
    monkeypatch.setenv("SIRPNEXUS_ALERTS_PREFIX", "sirp-api")
    respx.post("http://gateway.test/sirp-api/cases/cases/case-uuid/tasks").mock(
        return_value=Response(200, json={"id": "task-1", "title": "Investigasi"}),
    )
    s = Settings(_env_file=None)
    client = SIRPNexusClient(s)
    out = await client.add_case_task("case-uuid", title="Investigasi", assigned_to="")
    assert out["id"] == "task-1"
    sent = respx.calls.last.request
    assert sent.method == "POST"
    assert json.loads(sent.content) == {"title": "Investigasi", "assigned_to": ""}


@pytest.mark.asyncio
@respx.mock
async def test_get_case_hits_prefixed_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.setenv("SIRPNEXUS_URL", "http://gateway.test")
    monkeypatch.setenv("SIRPNEXUS_JWT", "x")
    monkeypatch.setenv("SIRPNEXUS_ALERTS_PREFIX", "sirp-api")
    respx.get("http://gateway.test/sirp-api/cases/cases/cid-1").mock(
        return_value=Response(200, json={"id": "cid-1", "title": "T"}),
    )
    s = Settings(_env_file=None)
    client = SIRPNexusClient(s)
    out = await client.get_case("cid-1")
    assert out["id"] == "cid-1"


def test_case_initial_task_titles_pipe_split(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.setenv("SIRPNEXUS_CASE_INITIAL_TASK_TITLES", "A| B |C")
    s = Settings(_env_file=None)
    assert _case_initial_task_titles(s) == ["A", "B", "C"]
