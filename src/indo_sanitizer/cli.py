"""Command-line interface for indo-text-sanitizer."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import stat
import sys
from pathlib import Path

from .redactor import Redactor
from .sanitizer import Sanitizer
from .types import EntityType, RedactionMode

_ENV_HMAC_KEY = "INDO_SANITIZER_HMAC_KEY"
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_NEGATIVE_NUMBER_RE = re.compile(r"^-\d+(?:\.\d+)?$")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="indo-sanitize",
        description="Offline Indonesian PII pre-filter and informal text normalizer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    san = sub.add_parser("sanitize", help="Redact PII and/or normalize Indonesian text.")
    src_group = san.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--text", help="Inline text string (avoid for sensitive PII).")
    src_group.add_argument(
        "--input",
        help="Input .txt or .csv file path, or '-' to read plain text from stdin.",
    )
    san.add_argument(
        "--columns",
        help="Comma-separated CSV column names to sanitize (default: all columns).",
    )
    san.add_argument(
        "--column",
        help="Deprecated alias for single CSV column (prefer --columns).",
    )
    san.add_argument(
        "--delimiter",
        help="CSV delimiter (auto-detects ',' vs ';' if omitted).",
    )
    san.add_argument(
        "--allow-formulas",
        action="store_true",
        help="Do not escape leading =/+/-/@ characters in CSV cells.",
    )
    san.add_argument(
        "--mode",
        choices=[m.value for m in RedactionMode],
        default=RedactionMode.PLACEHOLDER.value,
        help="Redaction strategy (default: placeholder). Hash mode reads "
        f"{_ENV_HMAC_KEY} from environment.",
    )
    san.add_argument("--no-redact", action="store_true", help="Skip PII redaction.")
    san.add_argument("--no-normalize", action="store_true", help="Skip slang normalization.")
    san.add_argument("--output", type=Path, help="Optional output file path.")
    san.add_argument(
        "--mapping-out",
        type=Path,
        help="Save placeholder->original mapping JSON (placeholder mode only).",
    )
    san.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting existing --output or --mapping-out files.",
    )

    res = sub.add_parser("restore", help="Restore placeholders back to original PII values.")
    res_group = res.add_mutually_exclusive_group(required=True)
    res_group.add_argument("--text", help="Inline sanitized text to restore.")
    res_group.add_argument(
        "--input",
        help="Sanitized .txt or .csv file path, or '-' to read from stdin.",
    )
    res.add_argument("--mapping", type=Path, required=True, help="JSON mapping file path.")
    res.add_argument("--output", type=Path, help="Optional output file path.")
    res.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing --output file.",
    )

    return parser


def _err(msg: str) -> int:
    print(f"Error: {msg}", file=sys.stderr)
    return 1


def _check_overwrite(path: Path | None, force: bool) -> str | None:
    if path is not None and path.exists() and not force:
        return f"output file already exists: {path} (pass --force to overwrite)"
    return None


def _write_secure_json(path: Path, payload: dict[str, str]) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _write_text_output(content: str, output: Path | None) -> None:
    if output is not None:
        output.write_text(content, encoding="utf-8")
    else:
        print(content)


def _escape_csv_formula(value: str) -> str:
    if _NEGATIVE_NUMBER_RE.match(value):
        return value
    if value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _detect_delimiter(sample_text: str) -> str:
    first_line = sample_text.splitlines()[0] if sample_text else ""
    if ";" in first_line and "," not in first_line:
        return ";"
    return ","


def _read_utf8_text(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def _parse_csv_rows(
    raw_csv: str,
    delimiter: str,
) -> tuple[list[str], list[dict[str, str]]]:
    lines = raw_csv.splitlines(keepends=True)
    reader = csv.DictReader(lines, delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row.")
    fieldnames = list(reader.fieldnames)
    rows: list[dict[str, str]] = []
    for row_num, row in enumerate(reader, start=2):
        if None in row:
            raise ValueError(
                f"Malformed CSV at line {row_num}: more fields than header columns."
            )
        cleaned_row = {col: (row[col] if row[col] is not None else "") for col in fieldnames}
        rows.append(cleaned_row)
    return fieldnames, rows


def _handle_sanitize(args: argparse.Namespace) -> int:
    mode = RedactionMode(args.mode)
    redact = not args.no_redact
    normalize = not args.no_normalize

    if args.mapping_out is not None and (not redact or mode != RedactionMode.PLACEHOLDER):
        return _err(
            "--mapping-out is only supported when redaction is enabled in 'placeholder' mode."
        )

    for target_path in (args.output, args.mapping_out):
        err_msg = _check_overwrite(target_path, args.force)
        if err_msg:
            return _err(err_msg)

    hmac_key: str | None = None
    if redact and mode == RedactionMode.HASH:
        hmac_key = os.environ.get(_ENV_HMAC_KEY)
        if not hmac_key:
            return _err(
                f"Mode 'hash' requires {_ENV_HMAC_KEY} to be set in the environment."
            )

    try:
        sanitizer = Sanitizer(redactor=Redactor(hmac_key=hmac_key))
    except ValueError as exc:
        return _err(str(exc))

    if args.text is not None:
        result = sanitizer.sanitize(args.text, redact=redact, normalize=normalize, mode=mode)
        _write_text_output(result.text, args.output)
        if args.mapping_out:
            _write_secure_json(args.mapping_out, result.mapping)
        return 0

    if args.input == "-":
        raw_text = sys.stdin.read()
        result = sanitizer.sanitize(raw_text, redact=redact, normalize=normalize, mode=mode)
        _write_text_output(result.text, args.output)
        if args.mapping_out:
            _write_secure_json(args.mapping_out, result.mapping)
        return 0

    input_path = Path(args.input)
    if not input_path.exists():
        return _err(f"input file not found: {input_path}")

    try:
        raw_content = _read_utf8_text(input_path)
    except UnicodeDecodeError:
        return _err(f"failed to decode {input_path} as UTF-8.")

    if input_path.suffix.lower() == ".csv":
        delimiter = args.delimiter or _detect_delimiter(raw_content)
        try:
            fieldnames, rows = _parse_csv_rows(raw_content, delimiter)
        except (csv.Error, ValueError) as exc:
            return _err(str(exc))

        if args.columns:
            target_cols = [c.strip() for c in args.columns.split(",") if c.strip()]
        elif args.column:
            target_cols = [args.column]
        else:
            target_cols = list(fieldnames)

        missing = [c for c in target_cols if c not in fieldnames]
        if missing:
            return _err(f"CSV column(s) not found: {', '.join(missing)}")

        shared_counters: dict[str, int] = {}
        shared_canonical_map: dict[tuple[EntityType, str], str] = {}
        combined_mapping: dict[str, str] = {}

        for row in rows:
            for col in target_cols:
                res = sanitizer.sanitize(
                    row[col],
                    redact=redact,
                    normalize=normalize,
                    mode=mode,
                    shared_counters=shared_counters,
                    shared_canonical_map=shared_canonical_map,
                )
                cell_value = res.text
                if not args.allow_formulas:
                    cell_value = _escape_csv_formula(cell_value)
                row[col] = cell_value
                for k, v in res.mapping.items():
                    combined_mapping.setdefault(k, v)

        if args.output is not None:
            with args.output.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=fieldnames, delimiter=delimiter)
                writer.writeheader()
                writer.writerows(rows)
        else:
            writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames, delimiter=delimiter)
            writer.writeheader()
            writer.writerows(rows)

        if args.mapping_out:
            _write_secure_json(args.mapping_out, combined_mapping)
        return 0

    result = sanitizer.sanitize(raw_content, redact=redact, normalize=normalize, mode=mode)
    _write_text_output(result.text, args.output)
    if args.mapping_out:
        _write_secure_json(args.mapping_out, result.mapping)
    return 0


def _load_mapping(path: Path) -> dict[str, str]:
    if not path.exists():
        raise FileNotFoundError(f"mapping file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("mapping JSON must be an object mapping placeholder -> original.")
    for key, val in data.items():
        if not isinstance(key, str) or not isinstance(val, str):
            raise ValueError("mapping JSON keys and values must all be strings.")
    return data


def _handle_restore(args: argparse.Namespace) -> int:
    err_msg = _check_overwrite(args.output, args.force)
    if err_msg:
        return _err(err_msg)

    try:
        mapping = _load_mapping(args.mapping)
    except (FileNotFoundError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return _err(str(exc))

    if args.text is not None:
        restored = Redactor.restore(args.text, mapping)
        _write_text_output(restored, args.output)
        return 0

    if args.input == "-":
        restored = Redactor.restore(sys.stdin.read(), mapping)
        _write_text_output(restored, args.output)
        return 0

    input_path = Path(args.input)
    if not input_path.exists():
        return _err(f"input file not found: {input_path}")

    try:
        raw_content = _read_utf8_text(input_path)
    except UnicodeDecodeError:
        return _err(f"failed to decode {input_path} as UTF-8.")

    restored = Redactor.restore(raw_content, mapping)
    _write_text_output(restored, args.output)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "sanitize":
        return _handle_sanitize(args)
    if args.command == "restore":
        return _handle_restore(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
