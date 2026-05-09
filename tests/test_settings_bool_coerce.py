"""Env bool coercion for flaky .env edits."""

from soc_agent.config.settings import Settings


def test_typo_tru_for_searxng_bool(monkeypatch) -> None:
    monkeypatch.setenv("SOC_AGENT_LOG_LEVEL", "INFO")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    monkeypatch.delenv("WAZUH_BACKEND", raising=False)

    monkeypatch.setenv(
        "WAZUH_BACKEND",
        "mock",
    )
    s = Settings(
        SOC_AGENT_LOG_LEVEL="INFO",
        WAZUH_BACKEND="mock",
        SEARXNG_ENRICH_ALERTS="tru",
    )
    assert s.searxng_enrich_alerts is True
