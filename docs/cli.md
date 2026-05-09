# Referensi CLI

Entri utama: `soc-agent` (Typer). Bantuan umum: `soc-agent --help`, per grup: `soc-agent <grup> --help`.

Opsi global: `--log-level LEVEL`.

## Perintah root

| Perintah | Deskripsi |
| --- | --- |
| `soc-agent version` | Versi paket (hidden tapi tersedia) |
| `soc-agent alert <id> [--json]` | Ambil satu alert dari SIEM aktif |
| `soc-agent triage <id> [--skip-enrichment]` | Enrichment + triase LLM + panel |
| `soc-agent watch` | Polling: enrichment + triase; auto-tiket mengikuti kebijakan |

## `soc-agent alerts`

Menampilkan alert **ternormalisasi** dari SIEM yang dikonfigurasi.

Opsi: `--severity`, `--rule`, `--host`, `--since-minutes N`, `--dedupe` (gabung host+rule, urut prioritas).

## `soc-agent investigate`

| Sub | Deskripsi |
| --- | --- |
| `host <hostname>` | Korelasi SQLite + `list_alerts` per host + sinopsis LLM opsional |

## `soc-agent ticket`

| Sub | Deskripsi |
| --- | --- |
| `get <case_id>` | GET case (SIRPNexus) |
| `sync <case_id> [--alert ID]` | Cache payload ke SQLite `sirp_case_sync` |
| `create --alert <alert_id>` | Triase penuh lalu buka case |
| `add-task --title …` | `POST` task ke case |
| `update <case_id>` | Stub roadmap |

Membutuhkan `SOC_TICKETING_PLATFORM=sirpnexus` dan kredensial valid (mis. `SIRPNEXUS_JWT`).

## `soc-agent operator`

Meja otomatis: ingest → SOC memory → enrichment → LLM → kebijakan tiket.

Opsi penting: `--once`, `--interval`, `--ticket-policy inherit|enable|disable`, `--min-severity`, `--enrich-floor`, `--max-fp`, `--no-ticket`, `--ticket-always`, `--narrate`, `--dedupe`.

## `soc-agent feedback`

| Sub | Deskripsi |
| --- | --- |
| `add <alert_id> <verdict>` | `tp` \| `fp` \| `benign` \| `inconclusive` + opsi `--note`, `--rule-key` |
| `list` | Riwayat feedback |
| `export` | Export untuk backup / analitik |

Verdict disuntikkan ke triase berikutnya sebagai **prior analis** (lihat `SOC_LEARNING_*`).

## `soc-agent report`

| Sub | Deskripsi |
| --- | --- |
| `summary [--days N]` | Agregasi triase dari SQLite |
| `export [--days N] [--format json\|csv] [-o file]` | Export baris investigasi |

## `soc-agent infra`

| Sub | Deskripsi |
| --- | --- |
| `searxng-up` | `docker compose up` stack SearXNG bawaan |
| `searxng-down [--volumes]` | `compose down` |
