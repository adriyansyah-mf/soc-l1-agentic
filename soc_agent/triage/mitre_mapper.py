"""Heuristic ATT&CK technique hints from keywords (non-LLM supplement)."""

from __future__ import annotations

_KEYWORDS: dict[str, tuple[str, str]] = {
    "brute force": ("T1110", "Brute Force"),
    "bruteforce": ("T1110", "Brute Force"),
    "failed password": ("T1110", "Brute Force"),
    "powershell": ("T1059.001", "PowerShell"),
    "encodedcommand": ("T1027", "Obfuscated Files or Information"),
    "base64": ("T1027", "Obfuscated Files or Information"),
    "lateral movement": ("T1021", "Remote Services"),
    "psexec": ("T1569.002", "Service Execution"),
    "mimikatz": ("T1003", "OS Credential Dumping"),
    "ransomware": ("T1486", "Data Encrypted for Impact"),
    "sql injection": ("T1190", "Exploit Public-Facing Application"),
    "web shell": ("T1505.003", "Web Shell"),
    "kerberoast": ("T1558.003", "Kerberoasting"),
}


def suggest_mitre_from_text(text: str) -> list[tuple[str, str]]:
    low = text.lower()
    out: list[tuple[str, str]] = []
    for k, v in _KEYWORDS.items():
        if k in low:
            out.append(v)
    # de-dupe by id
    seen: set[str] = set()
    uniq: list[tuple[str, str]] = []
    for tid, name in out:
        if tid in seen:
            continue
        seen.add(tid)
        uniq.append((tid, name))
    return uniq
