# Integrasi

## Wazuh (default)

- **`WAZUH_BACKEND=indexer`:** HTTP `POST` ke `{WAZUH_INDEXER_URL}/{WAZUH_ALERTS_INDEX}/_search` dengan body OpenSearch.
- **`WAZUH_BACKEND=mock`:** Fixture di memori (`mock-ssh-bruteforce`, dll.) — aman untuk demo.
- **Manager API:** digunakan jika fitur autentikasi/ekstensi membutuhkan JWT manager (lihat `WazuhClient.authenticate`).

**Timeout / error:** `ConnectTimeout` biasanya berarti tidak ada rute ke indexer (VPN, firewall, IP salah). Lihat [troubleshooting.md](troubleshooting.md).

## OpenSearch / Elastic (`SOC_SIEM_CONNECTOR=opensearch`)

- Tidak memakai variabel `WAZUH_INDEXER_*` untuk URL; gunakan `SIEM_*`.
- **`SIEM_DOCUMENT_PROFILE`:** `wazuh` memakai parser dokumen bentuk Wazuh; `ecs` memakai pemetaan ECS ringan.

## SIRPNexus (tiket)

- Proyek referensi: [SIRPNexus](https://github.com/adriyansyah-mf/SIRPNexus).
- Mode case: `cases_from_alert`, `cases_create`, `alert_escalate` — lihat tabel di `README.md` root atau [configuration.md](configuration.md).
- **Prefiks API:** `SIRPNEXUS_ALERTS_PREFIX` harus cocok dengan deployment (mis. `sirp-api`).

Matikan tiket: `SOC_TICKETING_PLATFORM=none`.

## Threat intelligence

Provider opsional (key kosong = dilewati dengan anggun):

- AbuseIPDB, VirusTotal, OTX, URLhaus, WHOIS/RDAP, GeoIP (ip-api.com).

Respons disimpan di cache SQLite (TTL) untuk mengurangi quota dan latensi.

## SearXNG

- Endpoint: `GET {SEARXNG_URL}/search?q=...&format=json`.
- **403 pada `format=json`:** Di `settings.yml` SearXNG pastikan `search.formats` mencakup `json`. Stack `extras/searxng` memasang `settings.yml` + volume.
- **Query:** Diutamakan **IOC** (hash, IP publik, domain, host dari URL), lalu nama rule; jika tidak ada IOC publik, fallback teks alert.
- **Fetch halaman opsional:** `SOC_SEARXNG_FETCH_*` — hanya URL dari hasil SearXNG, dengan penjagaan SSRF.

## LLM

- **Ollama:** model yang mampu mengikuti instruksi JSON.
- **Groq / Gemini:** set model yang mendukung output terstruktur; lihat dokumentasi vendor.
