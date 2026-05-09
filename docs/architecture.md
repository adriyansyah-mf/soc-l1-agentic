# Arsitektur

## Prinsip

1. **SIEM-agnostic:** Semua alert dari konektor manapun dipetakan ke **`NormalizedAlert`** (`soc_agent/models/alerts.py`).
2. **Enrichment → ringkasan:** Vendor TI dan SearXNG menghasilkan **bullet** teks singkat + `triage_hints`, bukan dump JSON mentah ke LLM.
3. **Triase terstruktur:** LLM wajib mengeluarkan JSON yang memvalidasi **`TriageResultSchema`** (klasifikasi, severity, confidence, `false_positive_probability`, MITRE, dll.).
4. **Memori lokal:** SQLite untuk investigasi, korelasi, cache provider, sinkron case SIRP, feedback analis.

## Alur tingkat tinggi

```
┌─────────────┐     ┌──────────────────┐     ┌─────────────────┐
│ AlertSource │────►│ EnrichmentAggregator │──►│ TriageEngine    │
│ (SIEM)      │     │ + IOC extract    │     │ + LLM           │
└─────────────┘     └────────┬─────────┘     └────────┬────────┘
                             │                        │
                             ▼                        ▼
                     ┌───────────────┐        ┌─────────────┐
                     │ MemoryRepository│       │ Case ticket  │
                     │ (SQLite)      │        │ (optional)   │
                     └───────────────┘        └─────────────┘
```

## Modul utama

| Modul | Fungsi |
| --- | --- |
| `soc_agent.siem` | `AlertSource`, `get_alert_source()` — Wazuh atau OpenSearch |
| `soc_agent.wazuh.client` | Indexer `_search`, mock fixtures |
| `soc_agent.siem.opensearch_client` | Konektor OpenSearch generik |
| `soc_agent.ticketing` | `TicketingClient`, `get_ticketing_client()` |
| `soc_agent.sirpnexus.client` | Implementasi SIRPNexus |
| `soc_agent.enrichment.aggregator` | Orkestrasi TI + SearXNG + filter risiko |
| `soc_agent.workflows.alert_pipeline` | `enrich_and_triage`, pipeline digest JSON |
| `soc_agent.workflows.ticket_workflow` | Deskripsi case + playbook + `ticket_from_alert` |
| `soc_agent.workflows.operator_workflow` | `ticket_policy_gate`, narasi opsional |
| `soc_agent.memory.repository` | Akses DB |
| `soc_agent.triage.engine` | Prompt + pemanggilan LLM |
| `soc_agent.llm.*` | Ollama, Gemini, Groq |

## Model alert

`NormalizedAlert` memuat antara lain: `id`, `timestamp`, `rule_id`, `rule_name`, `severity`, `agent_*`, `srcip`/`dstip`, `description`, `full_log`, `raw`, `mitre_ids`.

Parser Wazuh: `soc_agent/wazuh/parser.py` (`parse_wazuh_source`).  
Profil ECS ringan: `parse_ecs_source`.

## Digest enrichment

Workflow menyimpan ringkasan JSON (mis. `bullets`, `risk`, `triage_hints`) untuk dimasukkan ke desk tiket dan panel operator.

## Ekstensi

- **SIEM baru:** implementasikan protokol `AlertSource`, daftarkan di `get_alert_source()`.
- **Tiket baru:** implementasikan `TicketingClient`, daftarkan di `get_ticketing_client()`.
