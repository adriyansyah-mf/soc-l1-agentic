"""Incident ticket workflows (configurable SIRP / case client)."""

from __future__ import annotations

import json
import re

from soc_agent.config.settings import Settings
from soc_agent.core.exceptions import SIRPNexusError
from soc_agent.core.utils import utc_now_iso
from soc_agent.enrichment.extractor import extract_iocs_from_text
from soc_agent.llm.schemas import TriageResultSchema
from soc_agent.models.alerts import NormalizedAlert
from soc_agent.playbooks import L1Playbook, format_playbook_for_case, resolve_l1_playbook
from soc_agent.ticketing.protocol import TicketingClient
from soc_agent.triage.workflows import TriageContext


def _tag_slug(s: str) -> str:
    t = "".join(ch if ch.isalnum() or ch in "-" else "-" for ch in (s or "").lower().strip())
    return re.sub(r"-+", "-", t).strip("-")[:48] or "unknown"


def _case_title_ai_led(*, alert: NormalizedAlert, tri: TriageResultSchema) -> str:
    """Title emphasises AI classification and severity."""
    klass = tri.classification.replace("_", " ").strip()
    head = f"[SOC-Agent · {tri.severity.upper()}] {klass}"
    tail = ""
    if alert.rule_name:
        tail = alert.rule_name.strip()
    elif alert.id:
        tail = alert.id[:64]
    if tail:
        return f"{head} — {tail}"[:500].strip()
    return head[:500]


def _enrichment_text_block(enrichment_digest: str, *, max_chars: int = 15_000) -> str:
    """Turn pipeline JSON digest into readable text for case description."""
    raw = (enrichment_digest or "").strip()
    if not raw:
        return ""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return f"--- Threat intelligence (digest, non-JSON) ---\n{raw[:6000]}".strip()

    if not isinstance(data, dict):
        return f"--- Threat intelligence ---\n{str(data)[:6000]}".strip()

    lines: list[str] = ["--- Threat intelligence enrichment ---"]

    if data.get("pipeline") == "stub":
        floor = data.get("enrich_floor", "")
        sev = data.get("siem_severity", "")
        lines.append(
            "External threat intel lookups and LLM triage were skipped by policy "
            f"(SIEM severity `{sev}` below enrichment floor `{floor}`).",
        )
        block = "\n".join(lines)
        return block[:max_chars]

    risk = data.get("risk")
    if risk is not None:
        try:
            lines.append(f"Aggregate enrichment risk: {float(risk):.3f}")
        except (TypeError, ValueError):
            lines.append(f"Aggregate enrichment risk: {risk}")

    bullets = data.get("bullets") or []
    if bullets:
        lines.append("Provider findings:")
        for b in bullets:
            s = str(b).strip()
            if s:
                lines.append(f"- {s}")
    else:
        lines.append("No provider findings (no IOC hits or providers skipped / keys unset).")

    hints = data.get("triage_hints") or []
    if hints:
        lines.append("Enrichment triage hints:")
        for h in hints:
            s = str(h).strip()
            if s:
                lines.append(f"- {s}")

    block = "\n".join(lines).strip()
    return block[:max_chars]


def _evidence_playbook_block(
    *,
    alert: NormalizedAlert,
    tri: TriageResultSchema,
    enrichment_digest: str,
    playbook: L1Playbook,
) -> str:
    lines = [
        "--- L1 evidence & timeline (SOC-Agent) ---",
        f"Recorded at (UTC): {utc_now_iso()}",
        format_playbook_for_case(playbook),
        "",
        f"Model verdict: classification={tri.classification} | severity={tri.severity.upper()} | "
        f"FP_probability={float(tri.false_positive_probability):.3f} "
        "(confirm TP/FP before closing).",
    ]
    blob = "\n".join(
        x for x in [alert.description or "", alert.full_log or "", str(alert.srcip or "")] if x
    )
    iocs = extract_iocs_from_text(blob) if blob.strip() else []
    if iocs:
        lines.append("IOCs extracted from alert text (verify in TI section above):")
        seen: set[str] = set()
        for ioc in iocs[:28]:
            key = f"{ioc.type}:{ioc.value}"
            if key in seen:
                continue
            seen.add(key)
            lines.append(f"  - {ioc.type.value}: {ioc.value}")
    try:
        d = json.loads(enrichment_digest) if (enrichment_digest or "").strip() else {}
        if isinstance(d, dict) and d.get("bullets"):
            lines.append("TI highlights (subset):")
            for b in (d.get("bullets") or [])[:5]:
                if str(b).strip():
                    lines.append(f"  · {str(b).strip()}")
    except json.JSONDecodeError:
        pass
    return "\n".join(lines).strip()[:12_000]


def _case_description_ai_led(
    *,
    alert: NormalizedAlert,
    tri: TriageResultSchema,
    enrichment_digest: str = "",
) -> str:
    """Narrative and actions written from LLM triage; TI digest; SIEM identifiers as appendix."""
    parts: list[str] = [(tri.summary or "").strip()]

    enrich_block = _enrichment_text_block(enrichment_digest)
    if enrich_block:
        parts.append(enrich_block)

    playbook = resolve_l1_playbook(tri.classification)
    parts.append(
        _evidence_playbook_block(
            alert=alert,
            tri=tri,
            enrichment_digest=enrichment_digest,
            playbook=playbook,
        ),
    )

    if tri.recommended_actions:
        bullets = "\n".join(f"- {a}".strip() for a in tri.recommended_actions[:20] if str(a).strip())
        parts.append("Suggested actions\n" + bullets)

    if (tri.reasoning or "").strip():
        parts.append("AI reasoning (excerpt):\n" + tri.reasoning.strip()[:3800])

    siem_lines = [
        "--- Source / SIEM (reference) ---",
        f"Alert id: {alert.id}",
    ]
    if alert.rule_name:
        siem_lines.append(f"Rule: {alert.rule_name}")
    if alert.agent_name:
        siem_lines.append(f"Host / agent: {alert.agent_name}")
    if alert.srcip:
        siem_lines.append(f"Source IP: {alert.srcip}")
    if alert.description and (alert.description or "").strip():
        siem_lines.append("Original SIEM rule text:\n" + (alert.description or "").strip()[:4000])

    parts.append("\n".join(siem_lines))
    desc = "\n\n".join(p for p in parts if p).strip()
    return desc[:49_000]


def _case_tags_ai_led(*, tri: TriageResultSchema) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for candidate in ("soc-agent", _tag_slug(tri.classification), f"sev-{tri.severity.lower()}"):
        if candidate and candidate not in seen:
            seen.add(candidate)
            out.append(candidate)
        if len(out) >= 12:
            break
    for tid in tri.mitre_attack:
        if len(out) >= 12:
            break
        tg = tid.strip().upper()
        slug = _tag_slug(tg)
        if slug and slug not in seen:
            seen.add(slug)
            out.append(slug[:32])
    return out[:12]


def _case_initial_task_titles(settings: Settings) -> list[str]:
    raw = (settings.sirpnexus_case_initial_task_titles or "").strip()
    if not raw:
        return []
    return [t.strip() for t in raw.split("|") if t.strip()]


async def ticket_from_alert(
    sirp: TicketingClient,
    ctx: TriageContext,
) -> dict:
    """Open a case with LLM-authored title, description, tags; full triage JSON as a note."""
    tri = ctx.triage
    alert = ctx.alert

    ai_block = json.dumps(tri.model_dump(mode="json"), indent=2, default=str)

    title = _case_title_ai_led(alert=alert, tri=tri)
    description = _case_description_ai_led(
        alert=alert,
        tri=tri,
        enrichment_digest=ctx.enrichment_digest,
    )
    tags = _case_tags_ai_led(tri=tri)

    # Small structured lineage for gateways that merge extra JSON (not duplicated narrative).
    extra = {
        "confidence": round(float(tri.confidence), 4),
        "false_positive_probability": round(float(tri.false_positive_probability), 4),
        "mitre_attack": tri.mitre_attack,
    }

    payload = await sirp.create_case_from_alert(
        alert_id=alert.id,
        title=title,
        description=description,
        severity=tri.severity,
        tags=tags,
        extra=extra,
    )
    settings = sirp.settings
    case_id = str(payload.get("id") or payload.get("case_id") or "")
    initial_tasks: list[dict] = []
    if (
        case_id
        and case_id not in {"None", ""}
        and settings.sirpnexus_case_initial_tasks
    ):
        for ttitle in _case_initial_task_titles(settings):
            try:
                task_res = await sirp.add_case_task(case_id, title=ttitle)
                initial_tasks.append({"title": ttitle, "response": task_res})
            except SIRPNexusError as exc:
                err = exc.message
                if exc.details:
                    err = f"{err} ({exc.details})"
                initial_tasks.append({"title": ttitle, "error": err})
    if case_id and case_id not in {"None", ""}:
        await sirp.add_case_note(case_id, "SOC-Agent full triage JSON:\n" + ai_block)
    if initial_tasks:
        out = dict(payload)
        out["soc_agent_initial_tasks"] = initial_tasks
        return out
    return payload
