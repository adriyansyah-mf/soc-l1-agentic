"""Report queries on SQLite memory."""

from pathlib import Path

from soc_agent.config.settings import Settings
from soc_agent.memory.repository import MemoryRepository


def test_report_investigations_since(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("WAZUH_BACKEND", "mock")
    monkeypatch.delenv("WAZUH_INDEXER_URL", raising=False)
    db = tmp_path / "rep.sqlite"
    monkeypatch.setenv("SOC_AGENT_DB", str(db))
    s = Settings(_env_file=None)
    mem = MemoryRepository(s)
    mem.upsert_alert_context(
        alert_id="x1",
        hostname="h",
        severity="high",
        summary="s",
        triage_json="{}",
        rule_name="rule-a",
        classification="scanner",
        fp_probability=0.4,
        enrichment_risk=0.2,
    )
    rows = mem.investigations_since(since_iso="2000-01-01T00:00:00+00:00")
    assert len(rows) == 1
    assert rows[0][0] == "x1"
    assert rows[0][3] == "rule-a"
    assert rows[0][4] == "scanner"
    mem.close()
