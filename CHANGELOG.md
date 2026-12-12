# Changelog

All notable changes to this project will be documented in this file.

## [0.2.0] - 2026-12-13

### Breaking Changes
- **Keyed HMAC-SHA256 for `RedactionMode.HASH`:** Removed unsalted/truncated 32-bit SHA-256 hashing. `RedactionMode.HASH` is now fail-closed and raises `ValueError` unless an explicit `hmac_key` (>= 16 bytes) is provided to `Redactor` (or `INDO_SANITIZER_HMAC_KEY` is set in the environment for CLI). Digests are 128-bit (32 hex characters). Removed `hash_salt` parameter from `Redactor`.
- **Strict API Input Validation:** `Redactor` and `Sanitizer` now raise `TypeError` or `ValueError` for invalid `mode`, non-string inputs, or passing a raw string to `enabled_entities` instead of failing silently.
- **CSV CLI Behavior & Mapping Format:** `indo-sanitize sanitize` on CSV files now sanitizes **all columns by default** (use `--columns col1,col2` to restrict), exports flat restorable mappings (`<ENTITY_N> -> original`) instead of `row_N:<TOKEN>`, refuses overwriting existing files without `--force`, and neutralizes CSV formula injection (`=`, `+`, `-`, `@`) by default.
- **`SanitizeResult.original_text` Default:** Defaults to `None` unless `include_original=True` is passed to `Sanitizer.sanitize()`, reducing raw PII retention in memory.
- **Normalizer Meaning & Register Preservation:** Removed ambiguous slang mappings (`dr`, `km`, `lg`) and register-shifting pronouns (`gue`, `gw`, `lu`, `lo`) from the default dictionary (pronoun normalization is now opt-in via `normalize_pronouns=True`).

### Added
- Support for formatted NIK (` `, `-`, `.`), zero-width character stripping with exact original offset mapping, official 38-province Kemendagri code validation, and rejection of 17-digit sequences.
- Context-gated detectors for `KK`, `BANK_ACCOUNT`, `BPJS`, `SIM`, `PASSPORT`, and labeled `PERSON` (`Nama ...`, `a.n. ...`) / `ADDRESS` (`Jl. ...`, `Alamat: ...`) patterns.
- Flexible Indonesian license plate matching (lowercase, spaceless `B1234ABC`, dot-separated) with official regional prefix validation, `+62 (8xx)` phone formats, and full Indonesian landline area code support (`02xx`–`07xx`, `09xx`).
- Canonical entity deduplication across phone formatting variants (`0812...`, `+62 812...`, `62812...`) and email casing.
- `O(n log n)` coordinate-compressed segment tree overlap resolver replacing the `O(n²)` implementation.
- CLI stdin (`--input -`) support for `sanitize` and `restore`, UTF-8 BOM and semicolon CSV delimiter auto-detection, restrictive `0600` mapping file permissions, and `.gitignore` rules for `map*.json`.
- Safe `__repr__` on `Span`, `RedactionResult`, and `SanitizeResult` so logs do not print raw PII.
- Case-insensitive `Redactor.restore()` and pre-existing placeholder collision avoidance.

### Fixed
- Eliminated `ValueError` crashes on Unicode non-ASCII digits (`²`, Arabic-Indic digits) in `is_valid_nik` and `is_valid_luhn`.
- Preserved indentation, tabs, multiple spaces, and `ALL CAPS` casing in `IndonesianNormalizer`, plus hyphenated clitics (`yg-nya`).
- Resolved all `ruff` lint errors (`E501`, `B007`) and added threshold assertions to `benchmarks/run_benchmark.py`.

## [0.1.0] - 2026-12-12
- Initial MVP release.
