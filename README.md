# indo-text-sanitizer

**Offline-first Indonesian PII Redactor & Informal Text Normalizer** — zero external runtime dependencies, built for **UU PDP (UU No. 27 Tahun 2022)** compliance and LLM privacy pipelines.

## Problem Statement

Organizations, researchers, and SMEs in Indonesia frequently process unstructured Indonesian text (customer support chats, survey responses, campus feedback) or send prompts to external LLMs. Two practical gaps exist in mainstream NLP tooling:

1. **Western-centric PII Detectors:** Tools like Microsoft Presidio target US/EU formats (SSN, US phone numbers) and miss or misclassify Indonesian identifiers such as **NIK KTP**, **NPWP**, **+62/08xx phone numbers**, and **Indonesian license plates**.
2. **Noisy Informal Indonesian Text:** Real Indonesian chat data is packed with slang/abbreviations (`yg`, `bgt`, `gpp`, `otw`), expressive elongation (`bangeeeet`), and number reduplication (`jalan2`, `teman2nya`) that break downstream NLP or LLM prompts.

`indo-text-sanitizer` solves both in a single deterministic, reversible, offline pipeline.

## Architecture

```text
Raw Text
  │
  ▼
[1. Redactor] ──► Domain Validators (NIK birth-date/gender +40, Luhn, Context)
  │                └──► Overlap Interval Resolver (priority & longest-match)
  ▼
[2. Normalizer] ─► Splits around <NIK_1> / <PHONE_1> placeholders
  │                ├──► Elongation collapsing (preserves maaf/saat/taat)
  │                ├──► Number reduplication (jalan2 -> jalan-jalan)
  │                └──► Curated slang dictionary (src/indo_sanitizer/data/slang_id.json)
  ▼
Sanitized Text + Reversible Mapping (can be restored after LLM response!)
```

## Key Features

- **Zero Runtime Dependencies:** Pure Python 3.10+ standard library — safe for air-gapped or privacy-sensitive environments.
- **Domain-Validated Indonesian PII Detection:**
  - `NIK`: Validates 16-digit structure including province/regency codes, calendar birth date (`DDMMYY`), and the `+40` female birth-date offset.
  - `BANK_CARD`: Validates 13–19 digit card numbers with the **Luhn checksum**.
  - `NPWP`, `PHONE` (`08xx`, `+62`, `(021)`), `EMAIL`, and `PLATE` (`B 1234 ABC`).
- **Four Redaction Modes:** `placeholder` (reversible), `mask`, `hash` (salted SHA-256), and `tag`.
- **Placeholder-Aware Normalizer:** Cleans Indonesian slang without ever corrupting `<NIK_1>` or `<PHONE_1>` tokens.
- **CLI & Python API:** Works directly on inline text, `.txt` files, and `.csv` columns.

## Quick Start

### Installation (Editable / Local)

```bash
pip install -e .
```

### Python API

```python
from indo_sanitizer import RedactionMode, Sanitizer

sanitizer = Sanitizer()
raw = "Mhn bantuannya min, sy blm dpt verifikasi. NIK sy 3273015508990001 & no 081234567890"

result = sanitizer.sanitize(raw, mode=RedactionMode.PLACEHOLDER)
print(result.text)
# -> Mohon bantuannya min, saya belum dapat verifikasi. NIK saya <NIK_1> & no <PHONE_1>

# Send `result.text` safely to an LLM, then restore original values locally:
llm_reply = "Data <NIK_1> dan <PHONE_1> sudah kami proses."
print(sanitizer.restore(llm_reply, result.mapping))
# -> Data 3273015508990001 dan 081234567890 sudah kami proses.
```

### CLI Usage

```bash
# Sanitize inline text
indo-sanitize sanitize --text "Yg daftar NIK 3273015508990001" --mapping-out map.json

# Sanitize a specific column in a CSV file
indo-sanitize sanitize --input chats.csv --column pesan --output clean.csv --mapping-out map.json

# Restore placeholders
indo-sanitize restore --text "Data <NIK_1> valid" --mapping map.json
```

## Development & Testing

```bash
# Run unit tests (no extra dependencies required)
PYTHONPATH=src python -m unittest discover -s tests -v

# Or with pytest (after `pip install -e ".[dev]"`)
pytest -v

# Run synthetic benchmark
python benchmarks/run_benchmark.py
```

## Synthetic Benchmark

Measured on the synthetic Indonesian dataset in `benchmarks/run_benchmark.py` (7 sample messages, 9 ground-truth PII entities + negative slang-only and 16-digit tracking-number cases, 1,000 rounds):

- **Precision / Recall / F1:** `1.00 / 1.00 / 1.00` (synthetic starter suite)
- **Throughput:** ~7,600 docs/sec (~0.13 ms/doc)

> **Note:** Benchmark figures reflect the synthetic starter dataset and are meant as a regression baseline, not a claim over all real-world noisy text.

## Roadmap

- [ ] Expand `slang_id.json` with regional informal variants (Javanese/Sundanese-influenced Indonesian chat terms)
- [ ] Add Indonesian bank account number heuristics paired with bank-name context (`BCA`, `BRI`, `Mandiri`, `BNI`)
- [ ] Add optional NER fallback adapter for person names (`PERSON`) and street addresses (`ADDRESS`)
- [ ] Publish package to PyPI
