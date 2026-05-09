# Dokumentasi SOC-Agent

**SOC-Agent** adalah CLI analis SOC Level 1 berbasis terminal: menggabungkan **SIEM** (alert), **intel ancaman**, **LLM** untuk triase terstruktur, **memori SQLite**, dan **platform tiket / SIRP**.

## Daftar isi

| Dokumen | Isi |
| --- | --- |
| [Instalasi & setup](installation-and-setup.md) | Python, venv, dependensi, file `.env` |
| [Referensi konfigurasi](configuration.md) | Variabel lingkungan lengkap (SIEM, LLM, TI, tiket, operator) |
| [Arsitektur](architecture.md) | Alur data, modul inti, model `NormalizedAlert` |
| [Referensi CLI](cli.md) | Semua perintah `soc-agent` |
| [Integrasi](integrations.md) | Wazuh, OpenSearch, SIRPNexus, SearXNG, penyedia TI |
| [Operator & kebijakan tiket](operator-ticketing-policy.md) | Auto-tiket, FP, klasifikasi AI, watch |
| [Keamanan](security.md) | Data tidak tepercaya, rahasia, TLS |
| [Troubleshooting](troubleshooting.md) | Error umum (indexer, SearXNG, SQLite, Groq) |

## Cepat

```bash
cd soc-agent
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env   # isi kredensial Anda
soc-agent alerts
soc-agent operator --once
```

Detail: [installation-and-setup.md](installation-and-setup.md).

## Sumber kebenaran konfigurasi

1. **Contoh lengkap:** [`../.env.example`](../.env.example) di repositori  
2. **Kode:** `soc_agent/config/settings.py` (aliases env, validator, default)

## Kontribusi / versi

Lihat `README.md` di root proyek untuk visi produk dan roadmap ringkas.
