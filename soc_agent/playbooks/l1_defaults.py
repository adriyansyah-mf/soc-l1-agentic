"""Default SOC L1 checklists keyed by triage classification substrings."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class L1Playbook:
    slug: str
    title: str
    match_substrings: tuple[str, ...]
    steps: tuple[str, ...]


_DEFAULT_STEPS_GENERIC: tuple[str, ...] = (
    "Record alert id, rule name, and affected host in the case.",
    "Confirm time range and whether activity is still ongoing.",
    "Collect relevant log excerpts (auth, proxy, EDR) — paste or attach refs.",
    "Classify: true positive vs false positive vs needs L2 (document one line).",
    "If TP: contain (block / isolate / reset creds) per local runbook; if FP: note closure reason.",
    "Update ticket status and hand off with evidence pointers.",
)


PLAYBOOKS: tuple[L1Playbook, ...] = (
    L1Playbook(
        slug="brute-force-auth",
        title="Brute-force / authentication abuse",
        match_substrings=(
            "brute",
            "ssh",
            "rdp",
            "credential",
            "password",
            "spray",
            "login",
            "auth",
            "1110",
        ),
        steps=(
            "Identify source IP reputation (internal scanner vs internet).",
            "Check successful logins from same source around the window.",
            "Review account lockout / MFA status for targeted users.",
            "If attack continues: coordinate network block or WAF rule; document ticket.",
            "If benign scan: capture FP rationale and tune SIEM threshold if needed.",
            "Escalate to L2 if lateral movement or priv-esc signals appear.",
        ),
    ),
    L1Playbook(
        slug="malware-endpoint",
        title="Malware / suspicious execution",
        match_substrings=(
            "malware",
            "trojan",
            "ransomware",
            "payload",
            "virus",
            "powershell",
            "encoded",
            "defend",
            "1204",
        ),
        steps=(
            "Isolate host only if policy allows — otherwise alert endpoint owner.",
            "Pull process tree, hashes, and parent command line from EDR/SIEM.",
            "Submit hash / sample path to approved malware workflow (sandbox policy).",
            "Check persistence (registry, tasks, services) if execution confirmed.",
            "Network containment: block C2 IOCs at perimeter if validated.",
            "Escalate with timeline if encryption or mass execution observed.",
        ),
    ),
    L1Playbook(
        slug="phishing",
        title="Phishing / email-borne threat",
        match_substrings=("phish", "email", "spam", "attachment", "1566", "mailbox"),
        steps=(
            "Identify sender, subject, and recipients; preserve message headers if available.",
            "Search mailbox / gateway for mailbox rule changes or forwarding.",
            "Block sender domain / URL at secure mail gateway if malicious.",
            "Reset creds for users who clicked or submitted credentials.",
            "Hunt for similar messages across tenant (same attachment hash / URL).",
            "Close with lessons learned or escalate if BEC / fraud indicators.",
        ),
    ),
    L1Playbook(
        slug="web-scanner",
        title="Web / scanner / recon noise",
        match_substrings=("scan", "recon", "404", "sqlmap", "directory", "nikto", "web probe"),
        steps=(
            "Differentiate internet noise vs targeted app; note assets involved.",
            "Correlate with WAF/IPS blocks and volume over time.",
            "If single IP: temporary block vs permanent — follow change policy.",
            "Document FP if security testing or known scanner; tune detection.",
            "Escalate if successful exploitation or data exfil signals.",
        ),
    ),
    L1Playbook(
        slug="l1-generic",
        title="Generic L1 triage",
        match_substrings=(),
        steps=_DEFAULT_STEPS_GENERIC,
    ),
)


def resolve_l1_playbook(classification: str) -> L1Playbook:
    c = (classification or "").lower()
    for pb in PLAYBOOKS:
        if not pb.match_substrings:
            continue
        if any(m in c for m in pb.match_substrings):
            return pb
    for pb in PLAYBOOKS:
        if not pb.match_substrings:
            return pb
    return L1Playbook(slug="l1-generic", title="Generic", match_substrings=(), steps=_DEFAULT_STEPS_GENERIC)


def format_playbook_for_case(pb: L1Playbook) -> str:
    lines = [f"Playbook: {pb.slug} — {pb.title}", "Checklist (L1 — tick in your runbook / case):"]
    for i, step in enumerate(pb.steps, start=1):
        lines.append(f"  {i}. {step}")
    return "\n".join(lines)
