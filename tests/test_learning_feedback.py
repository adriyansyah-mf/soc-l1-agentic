"""Analyst feedback drives soft priors in triage prompts."""

import pytest

from soc_agent.config.settings import Settings
from soc_agent.memory.repository import MemoryRepository, rule_key_from_alert
from soc_agent.models.alerts import NormalizedAlert


def test_rule_key_prefers_rule_name():
    a = NormalizedAlert(id="1", rule_name="SSH Brute force", rule_id="100001")
    assert "ssh" in rule_key_from_alert(a)


def test_learning_hints_merge_same_rule(tmp_path, monkeypatch):
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    db = tmp_path / "l.sqlite"
    monkeypatch.setenv("SOC_AGENT_DB", str(db))
    s = Settings(_env_file=None)
    mem = MemoryRepository(s)
    mem.append_analyst_feedback(
        alert_id="a1",
        rule_key="ssh-brute",
        verdict="fp",
        note="scan noise",
        ai_classification="brute-force-ssh",
    )
    alert = NormalizedAlert(id="z", rule_name="ssh-brute", severity="high")
    h = mem.learning_hints_for_prompt(alert, max_hints=4)
    assert "fp" in h
    assert "Prior analyst" in h
    mem.close()


def test_build_triage_includes_feedback_block():
    from soc_agent.llm.prompts import build_triage_user_message

    u = build_triage_user_message(
        '{"id":"1"}',
        "{}",
        "{}",
        prior_analyst_feedback="Prior analyst labels:\n- verdict=fp",
    )
    assert "PRIOR_ANALYST_FEEDBACK" in u
    assert "verdict=fp" in u
