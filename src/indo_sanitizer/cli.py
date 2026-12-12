"""Command-line interface for indo-text-sanitizer."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from .redactor import Redactor
from .sanitizer import Sanitizer
from .types import RedactionMode


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="indo-sanitize",
        description="Offline Indonesian PII redactor and informal text normalizer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    san = sub.add_parser("sanitize", help="Redact PII and/or normalize Indonesian text.")
    src_group = san.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--text", help="Inline text string to sanitize.")
    src_group.add_argument("--input", type=Path, help="Input .txt or .csv file path.")
    san.add_argument("--column", help="Column name when --input is a CSV file.")
    san.add_argument(
        "--mode",
        choices=[m.value for m in RedactionMode],
        default=RedactionMode.PLACEHOLDER.value,
        help="Redaction strategy (default: placeholder).",
    )
    san.add_argument("--no-redact", action="store_true", help="Skip PII redaction.")
    san.add_argument("--no-normalize", action="store_true", help="Skip slang normalization.")
    san.add_argument("--output", type=Path, help="Optional output file path.")
    san.add_argument(
        "--mapping-out",
        type=Path,
        help="Save placeholder->original mapping JSON (only in placeholder mode).",
    )

    res = sub.add_parser("restore", help="Restore placeholders back to original PII values.")
    res_group = res.add_mutually_exclusive_group(required=True)
    res_group.add_argument("--text", help="Inline sanitized text to restore.")
    res_group.add_argument("--input", type=Path, help="Sanitized .txt file path.")
    res.add_argument("--mapping", type=Path, required=True, help="JSON mapping file path.")
    res.add_argument("--output", type=Path, help="Optional output file path.")

    return parser


def _write_or_print(content: str, output: Path | None) -> None:
    if output is not None:
        output.write_text(content, encoding="utf-8")
    else:
        print(content)


def _handle_sanitize(args: argparse.Namespace) -> int:
    sanitizer = Sanitizer()
    mode = RedactionMode(args.mode)
    redact = not args.no_redact
    normalize = not args.no_normalize

    if args.text is not None:
        result = sanitizer.sanitize(args.text, redact=redact, normalize=normalize, mode=mode)
        _write_or_print(result.text, args.output)
        if args.mapping_out:
            args.mapping_out.write_text(
                json.dumps(result.mapping, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        return 0

    input_path: Path = args.input
    if not input_path.exists():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 1

    if input_path.suffix.lower() == ".csv":
        if not args.column:
            print("Error: --column is required for CSV files.", file=sys.stderr)
            return 1
        combined_mapping: dict[str, str] = {}
        with input_path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames is None or args.column not in reader.fieldnames:
                print(f"Error: column '{args.column}' not found in CSV.", file=sys.stderr)
                return 1
            rows = list(reader)
            fieldnames = list(reader.fieldnames)

        for idx, row in enumerate(rows, start=1):
            res = sanitizer.sanitize(
                row[args.column],
                redact=redact,
                normalize=normalize,
                mode=mode,
            )
            row[args.column] = res.text
            for k, v in res.mapping.items():
                combined_mapping[f"row_{idx}:{k}"] = v

        out_path = args.output
        if out_path is not None:
            with out_path.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(rows)
        else:
            writer = csv.DictWriter(sys.stdout, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        if args.mapping_out:
            args.mapping_out.write_text(
                json.dumps(combined_mapping, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        return 0

    raw_text = input_path.read_text(encoding="utf-8")
    result = sanitizer.sanitize(raw_text, redact=redact, normalize=normalize, mode=mode)
    _write_or_print(result.text, args.output)
    if args.mapping_out:
        args.mapping_out.write_text(
            json.dumps(result.mapping, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    return 0


def _handle_restore(args: argparse.Namespace) -> int:
    mapping = json.loads(args.mapping.read_text(encoding="utf-8"))
    if args.text is not None:
        restored = Redactor.restore(args.text, mapping)
    else:
        restored = Redactor.restore(args.input.read_text(encoding="utf-8"), mapping)
    _write_or_print(restored, args.output)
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
