# indo-text-sanitizer

**Offline-first deterministic Indonesian PII pre-filter & informal text normalizer** — zero external runtime dependencies, built in pure Python standard library.

> **Scope & Limitations (Important):** `indo-text-sanitizer` is a **first-layer deterministic pre-filter**, **not** a standalone guarantee of UU PDP compliance or zero-leak LLM gating. Unlabeled free-form person names, unstructured street addresses, unspaced lowercase plates without context (`b1234abc`), space-separated single-digit phones, and regency/district (`kabupaten`/`kecamatan`) code tables (`01..99` range checked only) still require an ML/NER model, Kemendagri lookup dataset, and/or human review.

## Problem Statement

Organizations, researchers, and SMEs in Indonesia frequently clean unstructured Indonesian text (customer support chats, survey responses, campus feedback) before analytics or LLM prototyping. Two practical gaps exist in mainstream NLP tooling:

1. **Western-centric PII Detectors:** Tools like Microsoft Presidio target US/EU formats (SSN, US phone numbers) and miss Indonesian identifiers such as **NIK KTP**, **KK**, **NPWP**, **BPJS**, **+62/08xx/landline numbers**, and **Indonesian license plates**.
2. **Noisy Informal Indonesian Text:** Real Indonesian chat data contains slang/abbreviations (`yg`, `bgt`, `gpp`, `otw`), expressive elongation (`bangeeeet`), and number reduplication (`jalan2`, `teman2nya`) while needing formatting, indentation, and abbreviations like `Dr.` or `km` preserved.

## Architecture

```text
Raw Text
  │
  ▼
[1. Zero-Width Stripper] ──► Removes invisible chars while keeping exact original index map
  │
  ▼
[2. Deterministic Redactor] ─► Official NIK province/date/+40, Luhn, NPWP, Phone, Plate,
  │                             and context-labeled KK / Bank Account / BPJS / SIM / Passport / Person / Address
  │                             └──► O(n log n) coordinate-compressed segment tree overlap resolver
  ▼
[3. Placeholder-Aware Normalizer]
  │                             ├──► Preserves <ENTITY_N>, indentation, tabs, ALL CAPS
  │                             ├──► Elongation collapsing (preserves maaf/saat/taat)
  │                             └──► Number reduplication & curated slang (slang_id.json)
  ▼
Sanitized Text + Restorable Flat Mapping (0600 permissions)
```

## Key Features

- **Zero Runtime Dependencies:** Pure Python 3.10+ standard library.
- **Indonesian Format Coverage:**
  - `NIK`: Supports contiguous (`3273011508990001`) and separated (`3273 0115 0899 0001`, `-`, `.`) 16-digit NIKs, validates official 38 Kemendagri province codes, calendar birth dates (`DDMMYY`, `+40` female encoding), non-zero sequence, and rejects 17-digit numbers.
  - `PHONE`: Mobile (`08xx`, `+62 (812)...`) and Indonesian landline area codes (`021`, `0274`, `0341`, etc.) with canonical deduplication (`0812...` and `+62 812...` share the same placeholder).
  - `BANK_CARD`: Luhn-validated 13–19 digit card numbers.
  - `NPWP` (15-digit & 16-digit), `EMAIL`, `PLATE` (uppercase/lowercase, spaced, dot-separated, spaceless), plus context-labeled `KK`, `BANK_ACCOUNT`, `BPJS`, `SIM`, `PASSPORT`, `PERSON` (`Nama ...`), and `ADDRESS` (`Jl. ...`, `Alamat: ...`).
- **Fail-Closed Cryptographic Hashing:** `RedactionMode.HASH` uses **keyed HMAC-SHA256** (128-bit digest) and raises `ValueError` if no secret key (>= 16 bytes) is provided (`hmac_key` in Python API, `INDO_SANITIZER_HMAC_KEY` env var in CLI—no secret CLI flags).
- **Safe CLI & CSV Support:** Supports `--input -` (`stdin`), sanitizes all CSV columns by default (`--columns` optional), prevents CSV formula injection, writes restorable flat mappings with `0600` permissions, and refuses silent overwrites without `--force`.

## Quick Start

### Installation

```bash
pip install -e .
```

### Python API

```python
from indo_sanitizer import RedactionMode, Redactor, Sanitizer

sanitizer = Sanitizer()
raw = "Mhn bantuannya min, sy blm dpt verifikasi. NIK sy 3273015508990001 & no 081234567890"

result = sanitizer.sanitize(raw, mode=RedactionMode.PLACEHOLDER)
print(result.text)
# -> Mohon bantuannya min, saya belum dapat verifikasi. NIK saya <NIK_1> & no <PHONE_1>

llm_reply = "Data <NIK_1> dan <PHONE_1> sudah kami proses."
print(sanitizer.restore(llm_reply, result.mapping))
# -> Data 3273015508990001 dan 081234567890 sudah kami proses.

# Keyed HMAC-SHA256 hashing (fail-closed if hmac_key is omitted or < 16 bytes):
hashed = Redactor(hmac_key="replace-with-32-byte-secret-key!").redact(raw, mode=RedactionMode.HASH)
```

### CLI Usage

```bash
# Read from stdin (avoids exposing PII in shell history / process args)
echo "Yg daftar NIK 3273015508990001" | indo-sanitize sanitize --input - --mapping-out map.json

# Keyed hash mode via environment variable (minimum 16 bytes)
INDO_SANITIZER_HMAC_KEY="replace-with-32-byte-secret-key!" indo-sanitize sanitize --input chats.txt --mode hash

# Sanitize all columns in a CSV and restore later
indo-sanitize sanitize --input chats.csv --output clean.csv --mapping-out map.json
indo-sanitize restore --input clean.csv --mapping map.json --output restored.csv
```

> **Security & Platform Note:** Never commit `map*.json` files to version control (already listed in `.gitignore`). On POSIX systems, mapping files are created with `0600` permissions via `os.open` (`O_NOFOLLOW`); on Windows, POSIX file mode bits and `O_NOFOLLOW` are unavailable and permission enforcement is best-effort. `SanitizeResult` and `Span` implement redacted `__repr__` outputs, though `Span.text` and `mapping` still hold raw PII in memory for restoration. In CI, `pip==26.3.1`, `pytest==8.4.2`, and `ruff==0.9.10` are pinned; PEP 517 build isolation still resolves `setuptools` dynamically at install time.

## Development & Testing

```bash
# Run unit tests (no extra dependencies required)
PYTHONPATH=src python -m unittest discover -s tests -v

# Or with pytest & ruff (after `pip install -e ".[dev]"`)
ruff check src tests benchmarks
pytest -v

# Run synthetic regression benchmark (includes F1 & throughput assertions)
python benchmarks/run_benchmark.py
```

## Synthetic Benchmark

`benchmarks/run_benchmark.py` serves as a **regression baseline** on synthetic Indonesian messages (including separated NIKs, zero-width evasion, lowercase/spaceless plates, regional landlines, labeled entities, and negative non-PII cases). Synthetic F1 reflects only those test patterns, not real-world unlabeled recall.
