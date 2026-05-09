# SOC-Agent — Agentic AI SOC Analyst L1 CLI

Production-style **MVP** for a terminal-first blue-team assistant that ties together **Wazuh** (alerts), **Ollama** (structured triage), modular **threat intelligence**, **SQLite SOC memory**, and **SIRPNexus** (ticketing / cases). The UX is intentionally closer to an **operational security tool** than a chatbot.

### Documentation / Dokumentasi lengkap

Structured docs (Indonesian): **[`docs/README.md`](docs/README.md)** — installation, configuration, architecture, CLI, integrations (SIEM / SIRP / TI / SearXNG), operator & auto-ticket policy, security, troubleshooting.

## Features

- Async Typer + Rich console for operational workflows.
- Wazuh ingestion via **Indexer / OpenSearch patterns** (default) plus a **mock SIEM** path for dry-runs.
- Ollama `/api/generate` with **JSON formatting**, streaming support, retries/timeouts; optional cloud LLMs (**Gemini**, **Groq**) via `SOC_LLM_BACKEND`.
- **SIEM-agnostic ingestion**: all alerts normalize to one internal shape; `SOC_SIEM_CONNECTOR=wazuh` (Wazuh indexer or mock) or `opensearch` (generic OpenSearch/Elastic index, optional `SIEM_DOCUMENT_PROFILE=ecs`). Use `get_alert_source()` from `soc_agent.siem`.
- **Pluggable ticketing**: `SOC_TICKETING_PLATFORM=sirpnexus` (SIRPNexus client) or `none`. Workflows depend on a small `TicketingClient` protocol (`soc_agent.ticketing`) so you can add other SIRP/ITSM backends without changing triage logic.
- IOC extraction (IPv4/IPv6, domains, URLs, hashes, suspicious command lines, encoded PowerShell-ish strings).
- Modular TI providers (**AbuseIPDB**, **VirusTotal**, **OTX**, **URLhaus**, WHOIS/RDAP shim, GeoIP lab helper) with **SQLite-backed caching** and **token-efficient enrichment bullets** for LLM context.
- Lightweight **correlation memory** (IOC hits, host/agent activity, MITRE pivots) stored in SQLite.
- SIRPNexus client for **case-from-alert** scaffolding (paths best-effort vs deployed gateway).
- `watch` loop: poll → enrich → auto-triage → optional auto-ticket (guarded by JWT + flag).
- **`operator` desk**: autopilot dengan urutan bergaya analis (ingest → memori SOC → TI → LLM → keputusan tiket) + narasi satu kalimat opsional.

## Requirements

- Python **3.12+** (validated on 3.13 with a venv — use your platform’s supported runtime).
- Running **Ollama** with a JSON-capable model (`qwen2.5`, `llama3`, `mistral`, `deepseek`, etc.), **or** a **Groq** / **Gemini** API key if you set `SOC_LLM_BACKEND`.
- Optional: Wazuh Indexer reachable over HTTPS, TI API keys, SIRPNexus JWT.

## Quickstart (`uv`)

```bash
cd soc-agent
uv venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
uv pip install -e '.[dev]'
cp .env.example .env                     # populate secrets offline
soc-agent alerts
soc-agent alert mock-ssh-bruteforce --json
soc-agent triage mock-ssh-bruteforce --skip-enrichment  # skips outbound TI lookups
soc-agent investigate host web-server-01
soc-agent ticket create --alert mock-ssh-bruteforce     # requires SIRPNEXUS_JWT
soc-agent watch                                         # CTRL+C stops
soc-agent operator --once                                # autopilot satu cycle
soc-agent operator --ticket-policy enable --narrate     # desk penuh + voice note LLM
```

> No `uv`? Use `python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'`.

**.env lookup:** pertama `SOC_AGENT_ENV_FILE`, lalu `./.env` di **cwd**, lalu `soc-agent/.env` di checkout (jadi bisa jalan `/path/to/venv/bin/soc-agent` dari folder mana pun). Path relatif `SOC_AGENT_DB` di-resolve ke folder `.env` yang terbaca, lalu root checkout, baru cwd.

## CLI surface

| Command | Purpose |
| --- | --- |
| `soc-agent alerts [--severity] [--rule] [--host] [--since-minutes]` | Table view of normalized alerts |
| `soc-agent alert <id> [--json]` | Single alert snapshot + JSON syntax highlight |
| `soc-agent triage <id>` | TI enrichment → Ollama triage → SOC panel |
| `soc-agent investigate host <hostname>` | SQLite correlation + alerts + optional LLM synopsis |
| `soc-agent ticket create --alert <id>` | Runs triage, opens SIRPNexus case scaffolding |
| `soc-agent ticket update <case_id>` | Roadmap stub (TODO SOAR) |
| `soc-agent watch` | Live polling cadence driven by `SOC_POLL_INTERVAL_SECONDS` |
| `soc-agent operator …` | Full-auto desk: ingest→memori→TI→LLM→policy→tiket; flags `--once`, `--ticket-policy inherit\|enable\|disable`, `--narrate`, `--no-ticket`, `--ticket-always` |

Hidden helper: `soc-agent version`.

## Architecture (high-level)

```
Wazuh Indexer/mock ─┐        ┌─ ThreatIntel providers ─┐
                    ├► Core ├► Enrichment aggregator ─► SQLite IOC cache/memory
SIRPNexus Gateway ──┘        └─ LLM (Ollama / Gemini / Groq) ──┘
```

- **`soc_agent/workflows/alert_pipeline.py`** — ingestion + enrichment + triage orchestration + memory writes.
- **`soc_agent/triage/engine.py`** — prompt assembly with **delimiter trust boundaries** (`wrap_untrusted_evidence`).
- **`soc_agent/core/security.py`** — heuristic prompt-injection neutralization plus logging redactors.
- **`soc_agent/memory/repository.py`** — investigations, IOC stats, correlations, TTL cache rows.

Example Rich panel emitted by `soc-agent triage`:

```
╔══════════════════════════════════╗
║ ALERT TRIAGE RESULT (abcd-1234)  ║
╟──────────────────────────────────╢
║ classification: brute-force SSH  ║
║ Severity HIGH | Confidence 0.82  ║
║ MITRE: T1110                     ║
╚══════════════════════════════════╝
```

## Configuration (.env)

See `.env.example` for the authoritative list (`WAZUH_*`, `OLLAMA_*`, `GEMINI_*`, `GROQ_*`, TI keys, `SIRPNEXUS_*`, `SOC_*`). **Never commit secrets.**

### LLM backends (`SOC_LLM_BACKEND`)

| Value | Credentials | Notes |
| --- | --- | --- |
| `ollama` (default) | local `OLLAMA_URL` | JSON `format`; streaming toggle `OLLAMA_STREAM`. |
| `gemini` | `GEMINI_API_KEY` | Google AI Studio; `GEMINI_MODEL`, optional `GEMINI_API_BASE`. |
| `groq` | `GROQ_API_KEY` | [Groq](https://groq.com) OpenAI-compatible chat; default `GROQ_API_BASE=https://api.groq.com/openai/v1`; set `GROQ_MODEL` to a model that supports JSON mode (e.g. `llama-3.3-70b-versatile`). |

Key toggles:

- `WAZUH_BACKEND=mock|indexer` — defaults to **`mock`** for safe demos (`MOCK_ALERT_FIXTURES` ship in code).
- `WAZUH_INDEXER_URL=https://indexer:9200` + credentials when targeting real clusters.
- `SOC_WATCH_AUTO_TICKET=true` only when JWT + playbook ownership are squared away operationally.
- **`SOC_OPERATOR_*`** (`soc-agent operator`): escalation, severity tier, FP cap, batch/prefetch, narration.
- **Indexer HTTPS + cert errors** (`CERTIFICATE_VERIFY_FAILED`): set **`HTTP_VERIFY_TLS=false`** in lab/internal networks **or** trust your CA (`SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`).

## Security posture

1. Secrets load exclusively from `.env`/environment (`pydantic-settings`).
2. SIEM payloads are fenced as **UNTRUSTED DATA** upstream of prompts; heuristic filters strip common jailbreak clichés (`ignore previous instructions`, etc.).
3. Logs redact long hex blobs & JWT-ish strings (see `core/logging.py`).
4. Retries/backoffs wrap LLM/TI HTTP hotspots (`core/retry.py`).
5. Provider JSON is **summarized/bulleted** — raw vendor dumps never go to the LLM.

## Threat intelligence roadmap

Additional TODO anchors (explicitly tagged in-source as `TODO SOAR`):

- VirusTotal URL ID encoding lookups, AbuseIP bulk feeds, curated MaxMind geo.
- Confidence scoring tuned per provider tier + SLA.
- Playbook-triggered ticketing & bidirectional alert status mutation.

## SIRPNexus integration notes

Upstream project: [`SIRPNexus`](https://github.com/adriyansyah-mf/SIRPNexus). This client assumes **JWT** against the gateway base URL **`SIRPNEXUS_URL`**.

Routing is deployment-specific:

| `SIRPNEXUS_CASE_MODE` | Behaviour |
| --- | --- |
| `cases_from_alert` (default) | `POST /{prefix}/cases/cases/from-alert` + JSON (`alert_id`, `title`, …). Prefix empty ⇒ `/cases/cases/from-alert`. |
| **`cases_create`** | Same as typical **New case** UI: `POST /{prefix}/cases/cases` with `{ title, description, severity, owner: "", tags }`. SOC-Agent merges alert id + triage extras into `description`. |
| `alert_escalate` | `POST /{prefix}/alerts/alerts/<alert-document-id>/escalate` (empty body). |

**`SIRPNEXUS_ALERTS_PREFIX`** (default empty): include `sirp-api` when the gateway mounts under `/sirp-api/…` (`/sirp-api/cases/cases`, etc.).

JWT delivery: **`SIRPNEXUS_JWT_DELIVERY`** — `bearer` (Authorization header), **`cookie`** (browser-style `Cookie: sirp_token=…`), or **`both`** if your gateway accepts both.

Comments/timeline + status helpers try the prefixed `/…/cases/cases/{id}/…` path first, then fall back to bare `/cases/…/` when prefix is non-empty.

Because payload schemas evolve with services, failures should be triaged via gateway logs/OpenAPI snapshots from your deployment.

## Testing

```bash
pytest -q             # offline unit scopes (extractor/guardrails/parsing)
python -m compileall soc_agent  # sanity import graph
```

`tests/fixtures/sample_alert.json` includes synthetic payloads for parsers.

## Roadmap snapshots

| Quarter | Planned capability |
| --- | --- |
| Next | Normalize SIRPNexus OpenAPI bindings + timeline attachments |
| Next | Dedicated SOAR playbook runner + bidirectional webhook dedupe |
| Future | Streaming triage deltas + websocket live feed multiplexing LangGraph subgraphs |

## Local development screenshots (text mode)

`soc-agent alerts` emits a bordered Rich table colored by normalized severity tiers; `soc-agent alert --json` prints schema-stable JSON aligned with downstream SOAR ingestion.

---

**Responsible use:** outbound TI queries may expose internal IOCs — route via approved proxies, respect vendor ToS, and scrub before sharing.
