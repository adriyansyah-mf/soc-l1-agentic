"""Case text built for SIRPNexus should be LLM-led."""

import json

from soc_agent.llm.schemas import TriageResultSchema
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.workflows import ticket_workflow as tw


def test_case_description_puts_summary_first_then_siem():
    alert = NormalizedAlert(
        id="doc1",
        rule_name="Test rule",
        agent_name="h1",
        srcip="10.0.0.5",
        description="RULE TEXT FROM SIEM",
    )
    tri = TriageResultSchema(
        classification="brute-force-ssh",
        severity="high",
        confidence=0.88,
        false_positive_probability=0.2,
        mitre_attack=["T1110"],
        summary="LLM says attackers are hammering SSH.",
        recommended_actions=["Block src at firewall", "Reset creds"],
        reasoning="SYN flood of auth failures aligns with tooling.",
    )
    txt = tw._case_description_ai_led(alert=alert, tri=tri)
    assert txt.startswith("LLM says")
    assert "Suggested actions" in txt
    assert "- Block src at firewall" in txt
    assert "AI reasoning" in txt
    assert "Alert id: doc1" in txt
    assert "RULE TEXT FROM SIEM" in txt


def test_case_description_includes_enrichment_bullets():
    alert = NormalizedAlert(
        id="doc1",
        rule_name="Test rule",
        agent_name="h1",
        srcip="10.0.0.5",
        description="RULE TEXT",
    )
    tri = TriageResultSchema(
        classification="brute-force-ssh",
        severity="high",
        confidence=0.88,
        false_positive_probability=0.2,
        mitre_attack=["T1110"],
        summary="LLM narrative.",
        recommended_actions=["Act"],
        reasoning="Because.",
    )
    digest = json.dumps(
        {
            "bullets": ["VirusTotal: malicious=4 suspicious=0", "AbuseIPDB: abuseConfidenceScore=12"],
            "risk": 0.55,
            "triage_hints": ["Treat as hostile IP"],
        },
    )
    txt = tw._case_description_ai_led(alert=alert, tri=tri, enrichment_digest=digest)
    assert txt.startswith("LLM narrative.")
    assert "Threat intelligence enrichment" in txt
    assert "L1 evidence & timeline" in txt
    assert "brute-force-auth" in txt or "Checklist" in txt
    assert "Aggregate enrichment risk: 0.550" in txt
    assert "VirusTotal: malicious=4" in txt
    assert "Treat as hostile IP" in txt
    assert "Suggested actions" in txt


def test_case_title_reflects_classification():
    alert = NormalizedAlert(id="z", rule_name="Apache weirdness")
    tri = TriageResultSchema(
        classification="scanner",
        severity="medium",
        confidence=0.5,
        false_positive_probability=0.6,
        mitre_attack=[],
        summary="s",
        recommended_actions=[],
        reasoning="r",
    )
    t = tw._case_title_ai_led(alert=alert, tri=tri)
    assert "SOC-Agent" in t
    assert "MEDIUM" in t
    assert "scanner" in t.lower()
