# Referensi konfigurasi

Semua opsi di bawah dapat di-set lewat **environment variable** atau file **`.env`**. Nama env yang tercantum adalah alias resmi di `Settings` (bukan nama field Python).

## Inti

| Variabel | Deskripsi |
| --- | --- |
| `SOC_AGENT_LOG_LEVEL` | `INFO`, `DEBUG`, … |
| `SOC_AGENT_ENV_FILE` | Path eksplisit ke file env |
| `SOC_AGENT_DB` | Path SQLite memori (`investigations`, cache TI, feedback, dll.) |
| `HTTP_VERIFY_TLS` | `true`/`false` — verifikasi sertifikat TLS klien HTTP (matikan hanya di lab) |

## SIEM / sumber alert

| Variabel | Deskripsi |
| --- | --- |
| `SOC_SIEM_CONNECTOR` | `wazuh` (default) \| `opensearch` |
| **Wazuh** | |
| `WAZUH_BACKEND` | `indexer` \| `mock` \| `manager_events` |
| `WAZUH_URL` | Base URL API manager Wazuh |
| `WAZUH_USER` / `WAZUH_PASSWORD` | Basic auth manager |
| `WAZUH_INDEXER_URL` | Base URL OpenSearch/Wazuh Indexer (tanpa path index) |
| `WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD` | Auth indexer |
| `WAZUH_ALERTS_INDEX` | Pola index, mis. `wazuh-alerts-*` |
| `WAZUH_INDEXER_TIMEOUT_SECONDS` | Timeout HTTP indexer (detik) |
| **OpenSearch generik** (`SOC_SIEM_CONNECTOR=opensearch`) | |
| `SIEM_OPENSEARCH_URL` | Base URL cluster |
| `SIEM_OPENSEARCH_USER` / `SIEM_OPENSEARCH_PASSWORD` | Basic auth |
| `SIEM_ALERTS_INDEX` | Pola index |
| `SIEM_TIMESTAMP_FIELD` | Default `@timestamp` |
| `SIEM_RULE_ID_FIELD` | Default `rule.id` |
| `SIEM_HOSTNAME_FIELDS` | Koma: `agent.name,host.name` |
| `SIEM_DOCUMENT_PROFILE` | `wazuh` (bentuk dokumen Wazuh) \| `ecs` (ECS ringan) |

## LLM

| Variabel | Deskripsi |
| --- | --- |
| `SOC_LLM_BACKEND` | `ollama` \| `gemini` \| `groq` |
| **Ollama** | `OLLAMA_URL`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_SECONDS`, `OLLAMA_STREAM` |
| **Gemini** | `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_API_BASE`, `GEMINI_TIMEOUT_SECONDS` |
| **Groq** | `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_API_BASE`, `GROQ_TIMEOUT_SECONDS` |

## Threat intelligence

| Variabel | Deskripsi |
| --- | --- |
| `ABUSEIPDB_API_KEY` | Opsional |
| `VIRUSTOTAL_API_KEY` | Opsional |
| `OTX_API_KEY` | AlienVault OTX |
| `WHOIS_RDAP_TIMEOUT_SECONDS` | Timeout RDAP domain |

## GeoIP (lab)

| Variabel | Deskripsi |
| --- | --- |
| `SOC_GEOIP_INTERNAL_ISP` | Substring ISP (koma/pipe) yang ditandai **org-internal** di bullet GeoIP + hint triase |

## SearXNG

| Variabel | Deskripsi |
| --- | --- |
| `SEARXNG_URL` | Base URL instansi (mis. `http://127.0.0.1:8888`) |
| `SEARXNG_ENRICH_ALERTS` | Aktifkan cuplikan meta-pencarian |
| `SEARXNG_MIN_SEVERITY` | Floor severity SIEM (`low`…`critical`) |
| `SEARXNG_TIMEOUT_SECONDS`, `SEARXNG_USER_AGENT` | HTTP |
| `SEARXNG_MAX_RESULTS`, query panjang jawaban: lihat `settings` | |
| `SOC_SEARXNG_FETCH_PAGES` | Ambil teks dari URL hasil (SSRF-aware) |
| `SOC_SEARXNG_FETCH_MAX_URLS`, `SOC_SEARXNG_FETCH_MAX_CHARS`, `SOC_SEARXNG_FETCH_TIMEOUT_SECONDS` | |
| `SOC_ALERT_SEARCH_KEYWORDS_LLM` | Refine query lewat LLM sebelum SearXNG |
| `SOC_SEARXNG_COMPOSE_AUTO`, `SOC_AGENT_SEARXNG_COMPOSE` | Auto `docker compose` lokal |

Query bawaan SearXNG: **IOC dulu** (hash → IP publik → domain → host URL), lalu nama rule; fallback narasi rule+deskripsi+srcip.

## Tiket / SIRP

| Variabel | Deskripsi |
| --- | --- |
| `SOC_TICKETING_PLATFORM` | `sirpnexus` (default) \| `none` |
| `SIRPNEXUS_URL` | Base URL gateway |
| `SIRPNEXUS_JWT` | Token (atau kosong jika tidak pakai tiket) |
| `SIRPNEXUS_INTERNAL_TOKEN` | Header internal opsional |
| `SIRPNEXUS_CASE_MODE` | `cases_from_alert` \| `cases_create` \| `alert_escalate` |
| `SIRPNEXUS_ALERTS_PREFIX` | Mis. `sirp-api` → path `/sirp-api/cases/...` |
| `SIRPNEXUS_JWT_DELIVERY` | `bearer` \| `cookie` \| `both` |
| `SIRPNEXUS_CASE_INITIAL_TASKS` | Buat task awal setelah case ada |
| `SIRPNEXUS_CASE_INITIAL_TASK_TITLES` | Dipisah `\|` |

## Operator & watch

| Variabel | Deskripsi |
| --- | --- |
| `SOC_OPERATOR_AUTO_TICKET` | Auto buka case dari `operator` (jika lolos gate) |
| `SOC_OPERATOR_TICKET_MIN_SEVERITY` | Minimum **severity AI** untuk tiket (`low`…`critical`) |
| `SOC_OPERATOR_TICKET_MAX_FP_PROBABILITY` | Batas atas estimasi FP model (0–1) |
| `SOC_OPERATOR_ALERT_BATCH_SIZE`, `SOC_OPERATOR_PREFETCH_SEEN` | Batch alert |
| `SOC_OPERATOR_NARRATE_LLM` | Narasi satu kalimat |
| `SOC_OPERATOR_ENRICH_MIN_SEVERITY` | Floor severity **SIEM** untuk TI+LLM |
| `SOC_WATCH_AUTO_TICKET` | `watch`: auto tiket + **gate yang sama** seperti operator |
| `SOC_POLL_INTERVAL_SECONDS` | Interval `watch` |
| `SOC_SEVERITY_THRESHOLD` | Filter umum |

## Pembelajaran / feedback analis

| Variabel | Deskripsi |
| --- | --- |
| `SOC_LEARNING_IN_TRIAGE` | Suntikkan `analyst_feedback` ke prompt triase |
| `SOC_LEARNING_MAX_HINTS` | Maks. entri hint |

CLI: `soc-agent feedback add|list|export`.

## Lainnya

Lihat `.env.example` untuk komentar tambahan dan opsi yang jarang dipakai.
