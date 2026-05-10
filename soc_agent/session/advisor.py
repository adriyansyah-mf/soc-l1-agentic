"""Heuristic recommendations at end of watch/operator session (no extra LLM call)."""

from __future__ import annotations

from soc_agent.config.settings import Settings
from soc_agent.session.metrics import SessionRunMetrics


def render_session_advice_lines(metrics: SessionRunMetrics, settings: Settings) -> list[str]:
    """
    Bahasa Indonesia, ringkas, saran operasional — bukan keputusan otomatis.

    Thresholds are intentionally conservative to avoid noisy advice on tiny samples.
    """
    lines: list[str] = []

    touched = (
        metrics.alerts_new_processed
        + metrics.siem_poll_failures
        + metrics.pipeline_exceptions
        + metrics.operator_cycles
    )
    if touched == 0:
        lines.append("Tidak ada aktivitas yang tercatat di sesi ini — tidak ada saran otomatis.")
        return lines

    if metrics.siem_poll_failures >= 2:
        lines.append(
            "• **SIEM:** Gagal tarik alert beberapa kali — cek jaringan/VPN, URL indexer, "
            "kredensial, sertifikat TLS, dan `WAZUH_INDEXER_TIMEOUT_SECONDS` / `SIEM_OPENSEARCH_URL`.",
        )
    elif metrics.siem_poll_failures == 1:
        lines.append(
            "• **SIEM:** Satu kegagalan koneksi terjadi — jika berulang, investigasi seperti di atas.",
        )

    if metrics.pipeline_exceptions >= 1:
        lines.append(
            "• **Pipeline:** Ada error saat enrichment/triase — cek log, kunci API TI, "
            "dan ketersediaan backend LLM (`SOC_LLM_*` / Ollama).",
        )

    denom = metrics.full_triage_count + metrics.deep_investigation_skipped_count
    if denom >= 8:
        stub_ratio = metrics.deep_investigation_skipped_count / denom
        if stub_ratio >= 0.55 and metrics.deep_investigation_skipped_count >= 5:
            floor = (settings.operator_enrich_min_severity or "medium").strip()
            lines.append(
                f"• **Kebijakan tier:** Banyak alert tidak di-enrich/triase LLM karena di bawah "
                f"lantai `{floor}` — pertimbangkan **menaikkan level rule** di Wazuh untuk sinyal "
                f"yang penting, atau (dengan hati-hati) **menurunkan** `SOC_OPERATOR_ENRICH_MIN_SEVERITY` "
                f"jika terlalu banyak alert kritis yang terasa ‘terlewat’ otomatis.",
            )

    for rid, name, n, _avg_all, _stub, n_deep, avg_deep in metrics.rule_stats_for_advice()[:12]:
        if n_deep < 3:
            continue
        if avg_deep >= 0.62:
            label = f"`{name}`" if name else f"rule id `{rid}`"
            lines.append(
                f"• **Tuning rule:** {label} — **{n_deep}×** triase penuh dengan rata-rata estimasi FP **~{avg_deep:.2f}** — "
                f"pertimbangkan threshold, grup, deduplikasi, atau penyempitan pola di manager.",
            )

    if metrics.dedupe_merge_events >= 3:
        lines.append(
            "• **Volume:** Banyak penggabungan alert duplikat (host+rule) — pertimbangkan **suppresi** "
            "atau **jeda** di sumber rule, atau aturan dedup tambahan di SIEM.",
        )

    serious = sum(
        metrics.triage_severity_counts.get(k, 0)
        for k in ("high", "critical")
    )
    if (
        metrics.full_triage_count >= 5
        and serious >= 3
        and metrics.ticket_opened == 0
        and metrics.ticket_errors == 0
    ):
        lines.append(
            "• **Tiket:** Banyak triase severity tinggi tetapi **tidak ada case terbuka** — "
            "tinjau `SOC_OPERATOR_TICKET_*`, `SOC_OPERATOR_TICK_MIN_SEVERITY`, dan cap FP; "
            "atau aktifkan tiket jika memang seharusnya eskalasi.",
        )

    if metrics.ticket_errors >= 1:
        lines.append(
            "• **Tiket:** Ada kegagalan saat membuka tiket — cek `SIRPNEXUS_JWT`, URL gateway, "
            "dan mode case (`SIRPNEXUS_CASE_MODE`).",
        )

    if (
        settings.auto_ticket_on_watch
        and metrics.ticket_skipped_policy >= 5
        and metrics.ticket_opened == 0
        and metrics.ticket_errors == 0
        and metrics.alerts_new_processed >= 5
    ):
        lines.append(
            "• **Watch:** Auto-tiket sering dilewati oleh kebijakan — samakan harapan dengan "
            "`ticket_policy_gate` (severity minimal, FP cap) atau tinjau `SOC_OPERATOR_*` terkait tiket.",
        )

    if not lines:
        lines.append(
            "• Sesi berjalan normal menurut heuristik singkat — tidak ada pola kuat untuk saran otomatis. "
            "Gunakan `soc-agent report` / histori untuk review berkala.",
        )

    return lines
