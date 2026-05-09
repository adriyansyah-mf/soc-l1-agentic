# Troubleshooting

## Indexer / Wazuh: `ConnectTimeout` / `Indexer search failed`

- **Gejala:** HTTP tidak pernah tersambung ke `WAZUH_INDEXER_URL`.
- **Periksa:** Dari host yang menjalankan `soc-agent`: `curl -vk --connect-timeout 5 https://<indexer>:9200/`
- **Perbaikan:** VPN, routing, firewall port 9200, URL benar. Naikkan `WAZUH_INDEXER_TIMEOUT_SECONDS` jika link lambat.

## TLS / sertifikat internal

- **Gejala:** `certificate verify failed`.
- **Lab:** `HTTP_VERIFY_TLS=false` (hanya lingkungan terkendali).
- **Produksi:** pasang CA di trust store atau `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`.

## SearXNG: 403 pada `format=json`

- Bawaan upstream hanya mengizinkan `html`. Tambahkan `json` di `search.formats` pada `settings.yml`, lalu restart container. Lihat `extras/searxng/settings.yml`.

## SQLite: `unable to open database file`

- Path `SOC_AGENT_DB` relatif kini di-anchor ke folder `.env` / project. Atau set path absolut.
- Pastikan user OS punya izin tulis ke direktori tersebut.

## Groq: 429 / rate limit

- Klien mendukung retry dengan `retry-after` jika disediakan API.
- Kurangi paralelisme, ganti model, atau gunakan backend lain (`ollama`).

## Tiket: 401 / tidak terbuka

- Cek `SOC_TICKETING_PLATFORM`, `SIRPNEXUS_JWT`, `SIRPNEXUS_JWT_DELIVERY` (`cookie` vs `bearer`), dan `SIRPNEXUS_ALERTS_PREFIX`.

## Operator tidak memanggil TI / LLM

- **Floor severity SIEM:** `SOC_OPERATOR_ENRICH_MIN_SEVERITY` / `--enrich-floor` dapat melewati enrichment dalam untuk alert “noise” tier rendah (perilaku disengaja menghemat kuota).
