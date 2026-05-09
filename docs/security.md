# Keamanan

## Rahasia

- Simpan **API key**, **JWT**, dan **password** hanya di `.env` atau secret manager — **jangan** commit `.env`.
- `.gitignore` harus mencakup `.env`.

## Data tidak tepercaya

- Teks alert dan log dibungkus sebagai **bukti tidak tepercaya** di prompt (lihat `soc_agent/core/security.py`, `wrap_untrusted_evidence`).
- Heuristik mengurangi instruksi injeksi prompt yang umum; tetap anggap input SIEM bisa bermusuhan.

## Telemetri keluar

- **TI & SearXNG** mengirim IOC / kata kunci ke pihak ketiga — patuhi kebijakan organisasi dan gunakan proxy yang disetujui bila perlu.

## TLS

- **Jangan** mematikan verifikasi TLS (`HTTP_VERIFY_TLS=false`) di produksi kecuali dengan kompensasi kontrol jaringan yang jelas.

## Log

- Modul logging dapat meredaksi pola panjang (hex, token mirip JWT). Tinjau `soc_agent/core/logging.py` untuk detail.

## SearXNG fetch halaman

- Fitur `SOC_SEARXNG_FETCH_PAGES` mengikuti URL dari hasil pencarian — risiko SSRF diminimalkan dengan penjagaan di kode; matikan jika tidak diperlukan.
