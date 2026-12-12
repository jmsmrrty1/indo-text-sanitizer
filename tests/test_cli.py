"""Unit tests for the indo-sanitize CLI."""

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from indo_sanitizer.cli import main


class TestCLI(unittest.TestCase):
    def test_cli_inline_sanitize_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mapping_path = Path(tmp) / "map.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "sanitize",
                        "--text",
                        "Yg daftar NIK 3273011508990001",
                        "--mapping-out",
                        str(mapping_path),
                    ]
                )
            self.assertEqual(rc, 0)
            sanitized_text = buf.getvalue().strip()
            self.assertEqual(sanitized_text, "Yang daftar NIK <NIK_1>")
            self.assertTrue(mapping_path.exists())

            buf_restore = io.StringIO()
            with redirect_stdout(buf_restore):
                rc2 = main(
                    [
                        "restore",
                        "--text",
                        sanitized_text,
                        "--mapping",
                        str(mapping_path),
                    ]
                )
            self.assertEqual(rc2, 0)
            self.assertEqual(buf_restore.getvalue().strip(), "Yang daftar NIK 3273011508990001")

    def test_cli_csv_sanitize(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_csv = Path(tmp) / "chats.csv"
            out_csv = Path(tmp) / "clean.csv"
            map_json = Path(tmp) / "map.json"

            with in_csv.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=["id", "pesan"])
                writer.writeheader()
                writer.writerow({"id": "1", "pesan": "Yg ini no hp sy 081234567890"})

            rc = main(
                [
                    "sanitize",
                    "--input",
                    str(in_csv),
                    "--column",
                    "pesan",
                    "--output",
                    str(out_csv),
                    "--mapping-out",
                    str(map_json),
                ]
            )
            self.assertEqual(rc, 0)

            with out_csv.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(rows[0]["pesan"], "Yang ini no hp saya <PHONE_1>")
            saved_map = json.loads(map_json.read_text(encoding="utf-8"))
            self.assertEqual(saved_map["row_1:<PHONE_1>"], "081234567890")


if __name__ == "__main__":
    unittest.main()
