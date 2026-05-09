# Operator, watch & kebijakan tiket otomatis

## Kapan tiket otomatis dibuat?

Tiket **hanya** dibuat jika:

- **`operator`:** `SOC_OPERATOR_AUTO_TICKET=true` (atau `--ticket-policy enable`), **atau**
2. **`watch`:** `SOC_WATCH_AUTO_TICKET=true` dan `get_ticketing_client()` tidak `None`, **dan**
3. **`ticket_policy_gate`** mengembalikan `open_ticket=True`.

`Manual`:** `soc-agent ticket create` **tidak** diproteksi gate ini (analisa bisa memaksa eskalasi).

## Gate (`ticket_policy_gate`)

Urutan evaluasi:

1. **`--no-ticket`** → tidak ada tiket.
2. **`--ticket-always`** → **selalu** tiket (uji / eskalasi paksa).
3. **Klasifikasi AI “FP/benign”** → tidak tiket jika string `classification` cocok dengan heuristik (mis. `false_positive`, `benign`, mengandung “false positive”, …). Lihat `triage_classification_blocks_ticket` di `operator_workflow.py`.
4. **Severity AI** ≥ `SOC_OPERATOR_TICKET_MIN_SEVERITY` (atau `--min-severity`).
5. **`false_positive_probability`** ≤ `SOC_OPERATOR_TICKET_MAX_FP_PROBABILITY` (atau `--max-fp`).

Jika langkah 3–5 gagal, alasan ditampilkan di UI operator / baris `watch` (`AUTO-TICKET skipped: …`).

## Peran LLM

Prompt L1 (`SOC_L1_SYSTEM_PROMPT`) meminta model:

- Mengisi `classification` dan `false_positive_probability` konsisten dengan bukti.
- Jika FP/benign, gunakan klasifikasi eksplisit (`false_positive`, `benign`) dan FP tinggi — agar gate klasifikasi + batas FP bekerja.

**Penting:** Ini adalah **estimasi model**, bukan verdict forensik.

## Selaraskan dengan kebutuhan SOC

- **Lebih agresif men-ticket:** naikkan `SOC_OPERATOR_TICKET_MAX_FP_PROBABILITY`, turunkan `SOC_OPERATOR_TICKET_MIN_SEVERITY`, atau pakai `--ticket-always` untuk satu sesi.
- **Lebih konservatif:** turunkan cap FP, naikkan tier severity, atau andalkan klasifikasi `false_positive` dari model + feedback analis (`soc-agent feedback`).
