"""Settings validation for Groq LLM."""

import pytest

from soc_agent.config.settings import LLMBackend, Settings


def test_groq_backend_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.setenv("SOC_LLM_BACKEND", "groq")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    with pytest.raises(ValueError, match="GROQ_API_KEY"):
        Settings(_env_file=None)


def test_groq_accepted_when_key_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.setenv("SOC_LLM_BACKEND", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_dummy_test_key")

    s = Settings(_env_file=None)
    assert s.llm_backend == LLMBackend.groq
