"""Unit tests for the indo-sanitize CLI."""

import csv
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from indo_sanitizer.cli import main


class TestCLI(unittest.TestCase):
    def test_cli_inline_and_stdin_sanitize_and_restore(self) -> None:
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

            # Test stdin mode ("--input -").
            stdin_buf = io.StringIO("Yg lain HP 081234567890")
            out_buf = io.StringIO()
            with patch("sys.stdin", stdin_buf), redirect_stdout(out_buf):
                rc_stdin = main(["sanitize", "--input", "-"])
            self.assertEqual(rc_stdin, 0)
            self.assertEqual(out_buf.getvalue().strip(), "Yang lain HP <PHONE_1>")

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

    def test_cli_txt_and_hash_env_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_txt = Path(tmp) / "note.txt"
            out_txt = Path(tmp) / "clean.txt"
            in_txt.write_text("HP sy 081234567890", encoding="utf-8")

            err_buf = io.StringIO()
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("INDO_SANITIZER_HMAC_KEY", None)
                with redirect_stderr(err_buf):
                    rc_fail = main(["sanitize", "--input", str(in_txt), "--mode", "hash"])
                self.assertEqual(rc_fail, 1)
                self.assertIn("INDO_SANITIZER_HMAC_KEY", err_buf.getvalue())

            with patch.dict(os.environ, {"INDO_SANITIZER_HMAC_KEY": "x"}):
                err_short = io.StringIO()
                with redirect_stderr(err_short):
                    rc_short = main(["sanitize", "--input", str(in_txt), "--mode", "hash"])
                self.assertEqual(rc_short, 1)
                self.assertIn("16 bytes", err_short.getvalue())

            with patch.dict(os.environ, {"INDO_SANITIZER_HMAC_KEY": "my-strong-secret-key-16b"}):
                rc_ok = main(
                    [
                        "sanitize",
                        "--input",
                        str(in_txt),
                        "--mode",
                        "hash",
                        "--output",
                        str(out_txt),
                    ]
                )
                self.assertEqual(rc_ok, 0)
            self.assertRegex(out_txt.read_text(encoding="utf-8"), r"^HP saya <PHONE:[a-f0-9]{32}>$")

    def test_cli_csv_all_columns_formula_escape_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_csv = Path(tmp) / "chats.csv"
            out_csv = Path(tmp) / "clean.csv"
            restored_csv = Path(tmp) / "restored.csv"
            map_json = Path(tmp) / "map.json"

            # Semicolon delimiter + UTF-8 BOM + PII in second column + formula injection.
            in_csv.write_text(
                "\ufeffpesan;email;rumus;saldo\n"
                "Yg ini no hp 081234567890;budi@example.com;=2+5+cmd|calc;-50000\n",
                encoding="utf-8",
            )

            rc = main(
                [
                    "sanitize",
                    "--input",
                    str(in_csv),
                    "--output",
                    str(out_csv),
                    "--mapping-out",
                    str(map_json),
                ]
            )
            self.assertEqual(rc, 0)

            with out_csv.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh, delimiter=";"))
            self.assertEqual(rows[0]["pesan"], "Yang ini no hp <PHONE_1>")
            self.assertEqual(rows[0]["email"], "<EMAIL_1>")
            self.assertEqual(rows[0]["rumus"], "'=2+5+cmd|calc")
            self.assertEqual(rows[0]["saldo"], "-50000")

            # Mapping must be directly restorable via `indo-sanitize restore`.
            rc_res = main(
                [
                    "restore",
                    "--input",
                    str(out_csv),
                    "--mapping",
                    str(map_json),
                    "--output",
                    str(restored_csv),
                ]
            )
            self.assertEqual(rc_res, 0)
            with restored_csv.open("r", encoding="utf-8", newline="") as fh:
                restored_rows = list(csv.DictReader(fh, delimiter=";"))
            self.assertEqual(restored_rows[0]["pesan"], "Yang ini no hp 081234567890")
            self.assertEqual(restored_rows[0]["email"], "budi@example.com")

            flat_map = json.loads(map_json.read_text(encoding="utf-8"))
            self.assertEqual(
                flat_map,
                {"<PHONE_1>": "081234567890", "<EMAIL_1>": "budi@example.com"},
            )

    def test_cli_error_handling_no_tracebacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_enc = Path(tmp) / "latin1.txt"
            bad_enc.write_bytes(b"\xff\xfe\xfa")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = main(["sanitize", "--input", str(bad_enc)])
            self.assertEqual(rc, 1)

            # Non-placeholder mapping-out rejected.
            txt = Path(tmp) / "ok.txt"
            txt.write_text("halo", encoding="utf-8")
            with redirect_stderr(err):
                rc2 = main(
                    [
                        "sanitize",
                        "--input",
                        str(txt),
                        "--mode",
                        "tag",
                        "--mapping-out",
                        str(Path(tmp) / "m.json"),
                    ]
                )
            self.assertEqual(rc2, 1)

            # Corrupt mapping JSON rejected cleanly.
            bad_map = Path(tmp) / "bad.json"
            bad_map.write_text("[1, 2, 3]", encoding="utf-8")
            with redirect_stderr(err):
                rc3 = main(["restore", "--text", "<NIK_1>", "--mapping", str(bad_map)])
            self.assertEqual(rc3, 1)

            # Overwrite protection unless --force is passed.
            out_existing = Path(tmp) / "existing.txt"
            out_existing.write_text("keep", encoding="utf-8")
            with redirect_stderr(err):
                rc4 = main(["sanitize", "--text", "halo", "--output", str(out_existing)])
            self.assertEqual(rc4, 1)
            self.assertEqual(out_existing.read_text(encoding="utf-8"), "keep")

    def test_cli_edge_inputs_never_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            txt = Path(tmp) / "sample.txt"
            txt.write_text("halo", encoding="utf-8")

            cases = [
                (["sanitize", "--input", str(txt), "--delimiter", ";;"], True),
                (["sanitize", "--input", str(tmp)], True),
                (
                    [
                        "sanitize",
                        "--text",
                        "NIK 3273011508990001",
                        "--mapping-out",
                        str(Path(tmp) / "missing_dir" / "map.json"),
                    ],
                    True,
                ),
            ]
            for argv, expect_empty_stdout in cases:
                out_buf = io.StringIO()
                err_buf = io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = main(argv)
                self.assertEqual(rc, 1)
                self.assertTrue(err_buf.getvalue().startswith("Error:"))
                self.assertNotIn("Traceback", err_buf.getvalue())
                if expect_empty_stdout:
                    self.assertEqual(out_buf.getvalue(), "")

    def test_cli_csv_duplicate_headers_formula_and_sniffer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dup_csv = Path(tmp) / "dup.csv"
            dup_csv.write_text("id,pesan,pesan\n1,a,b\n", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc_dup = main(["sanitize", "--input", str(dup_csv)])
            self.assertEqual(rc_dup, 1)
            self.assertIn("Duplicate CSV column", err.getvalue())

            # Non-target column formula + leading spaces + negative number + ambiguous header.
            in_csv = Path(tmp) / "mixed.csv"
            out_csv = Path(tmp) / "mixed_out.csv"
            in_csv.write_text(
                "id;pesan,catatan;rumus_spasi;saldo\n"
                "1;halo dunia;  =cmd|calc;-5\n"
                "2;yg ini aman;=SUM(A1);10\n",
                encoding="utf-8",
            )
            rc_ok = main(
                [
                    "sanitize",
                    "--input",
                    str(in_csv),
                    "--columns",
                    "id",
                    "--output",
                    str(out_csv),
                ]
            )
            self.assertEqual(rc_ok, 0)
            with out_csv.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh, delimiter=";"))
            self.assertEqual(rows[0]["pesan,catatan"], "halo dunia")
            self.assertEqual(rows[0]["rumus_spasi"], "'  =cmd|calc")
            self.assertEqual(rows[0]["saldo"], "-5")
            self.assertEqual(rows[1]["rumus_spasi"], "'=SUM(A1)")

    @unittest.skipIf(os.name == "nt", "POSIX file mode bits and O_NOFOLLOW")
    def test_mapping_file_permissions_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / "map.json"
            rc = main(
                [
                    "sanitize",
                    "--text",
                    "NIK 3273011508990001",
                    "--mapping-out",
                    str(map_path),
                    "--output",
                    str(Path(tmp) / "out.txt"),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(stat.S_IMODE(map_path.stat().st_mode), 0o600)

            # Overwriting existing 0644 file with --force must tighten to 0600.
            os.chmod(map_path, 0o644)
            rc2 = main(
                [
                    "sanitize",
                    "--text",
                    "NIK 3273011508990001",
                    "--mapping-out",
                    str(map_path),
                    "--output",
                    str(Path(tmp) / "out.txt"),
                    "--force",
                ]
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(stat.S_IMODE(map_path.stat().st_mode), 0o600)

            # Symlink target must be rejected cleanly.
            target = Path(tmp) / "real.json"
            target.write_text("{}", encoding="utf-8")
            sym = Path(tmp) / "sym.json"
            sym.symlink_to(target)
            err = io.StringIO()
            with redirect_stderr(err):
                rc3 = main(
                    [
                        "sanitize",
                        "--text",
                        "NIK 3273011508990001",
                        "--mapping-out",
                        str(sym),
                        "--force",
                    ]
                )
            self.assertEqual(rc3, 1)
            self.assertTrue(err.getvalue().startswith("Error:"))


if __name__ == "__main__":
    unittest.main()
