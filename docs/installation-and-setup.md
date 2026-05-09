# Instalasi & setup

## Persyaratan

- **Python 3.12+** (diuji juga pada 3.13)
- Akses jaringan ke: SIEM/indexer (opsional), LLM (Ollama lokal atau Groq/Gemini), TI publik (opsional), SIRP/tiket (opsional)

## Instalasi

### Menggunakan `pip` + venv (disarankan)

```bash
cd soc-agent
python3 -m venv .venv
source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Paket `[dev]` menyertakan `pytest`, `pytest-asyncio`, `respx` untuk pengujian.

### Menggunakan `uv`

```bash
cd soc-agent
uv venv && source .venv/bin/activate
uv pip install -e ".[dev]"
```

## File lingkungan

1. Salin contoh:

   ```bash
   cp .env.example .env
   ```

2. Isi **minimal** untuk demo lokal **tanpa** indexer nyata:

   - `WAZUH_BACKEND=mock`
   - `SOC_LLM_BACKEND=ollama` + jalankan Ollama, atau `groq` / `gemini` + API key

3. Urutan pemuatan `.env` (lihat `soc_agent/config/settings.py`):

   - `SOC_AGENT_ENV_FILE` (path absolut opsional)
   - `./.env` relatif **current working directory**
   - `soc-agent/.env` di checkout (jika ada `pyproject.toml`)

4. **Database lokal** `SOC_AGENT_DB`:

   - Path **relatif** di-resolve ke folder `.env` yang terpakai, lalu root project, lalu `cwd` — agar `soc-agent operator` konsisten meski dijalankan dari folder induk.

## Verifikasi

```bash
soc-agent version
soc-agent alerts                    # dengan mock SIEM
soc-agent alert mock-ssh-bruteforce --json
soc-agent triage mock-ssh-bruteforce --skip-enrichment
pytest -q
```

## Docker (SearXNG opsional)

Stack minimal ada di `extras/searxng/docker-compose.yml`. Lihat [integrations.md](integrations.md) bagian SearXNG, atau:

```bash
soc-agent infra searxng-up
```
