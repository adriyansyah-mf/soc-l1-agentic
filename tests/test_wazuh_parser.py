"""Normalizer tests for mocked Wazuh documents."""

import json
from pathlib import Path

from soc_agent.wazuh.parser import parse_wazuh_source


FIXTURE = Path(__file__).parent / "fixtures" / "sample_alert.json"


def test_parse_fixture_document():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    alert = parse_wazuh_source(str(data["_id"]), data["_source"])
    assert alert.id == "unit-test-alert"
    assert alert.severity == "high"
    assert "T1110" in alert.mitre_ids

