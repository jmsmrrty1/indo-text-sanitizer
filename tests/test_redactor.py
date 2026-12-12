"""Unit tests for Indonesian PII Redactor."""

import time
import unittest

from indo_sanitizer import EntityType, RedactionMode, Redactor
from indo_sanitizer.redactor import resolve_overlaps
from indo_sanitizer.types import Span


class TestRedactor(unittest.TestCase):
    def setUp(self) -> None:
        self.redactor = Redactor()

    def test_detects_indonesian_entities_and_canonical_dedup(self) -> None:
        text = (
            "Halo, NIK saya 3273 0115 0899 0001, NPWP 12.345.678.9-012.345, "
            "hubungi +62 (812) 3456-7890 atau BUDI@example.co.id. "
            "Plat motor b 1234 abc. Hubungi lagi 081234567890 dan budi@example.co.id."
        )
        result = self.redactor.redact(text, mode=RedactionMode.PLACEHOLDER)

        self.assertIn("<NIK_1>", result.text)
        self.assertIn("<NPWP_1>", result.text)
        self.assertIn("<PHONE_1>", result.text)
        self.assertIn("<EMAIL_1>", result.text)
        self.assertIn("<PLATE_1>", result.text)
        # Canonical deduplication collapses +62 (812)... and 0812... into <PHONE_1>.
        self.assertEqual(result.text.count("<PHONE_1>"), 2)
        self.assertNotIn("<PHONE_2>", result.text)
        self.assertEqual(result.text.count("<EMAIL_1>"), 2)
        self.assertNotIn("<EMAIL_2>", result.text)
        self.assertEqual(result.entity_counts["PHONE"], 2)

    def test_zero_width_evasion_and_formatted_variants(self) -> None:
        zw_nik = "3273\u200b0115\u200c0899\u200d0001"
        zw_phone = "0812\u200b3456\u200b7890"
        text = f"NIK {zw_nik}, HP {zw_phone}, plat B1234ABC & B.456.XYZ, Yogya 0274-555019"
        spans = self.redactor.detect(text)
        types = [s.entity_type for s in spans]
        self.assertEqual(
            types,
            [
                EntityType.NIK,
                EntityType.PHONE,
                EntityType.PLATE,
                EntityType.PLATE,
                EntityType.PHONE,
            ],
        )
        # Offsets must slice the exact original text including zero-width chars.
        self.assertEqual(text[spans[0].start : spans[0].end], zw_nik)
        self.assertEqual(text[spans[1].start : spans[1].end], zw_phone)

    def test_labeled_entities_and_context_identifiers(self) -> None:
        text = (
            "Nama Budi Santoso, Jl. Merdeka No. 10 Jakarta, "
            "rek BCA 1234567890, BPJS 0001234567890, No KK 3273011508990001, "
            "npwpnya adalah 123456789012345, paspor X 123456, SIM 1234-5678-901234"
        )
        res = self.redactor.redact(text, mode=RedactionMode.PLACEHOLDER)
        self.assertIn("<PERSON_1>", res.text)
        self.assertIn("<ADDRESS_1>", res.text)
        self.assertIn("<BANK_ACCOUNT_1>", res.text)
        self.assertIn("<BPJS_1>", res.text)
        self.assertIn("<KK_1>", res.text)
        self.assertIn("<NPWP_1>", res.text)
        self.assertIn("<PASSPORT_1>", res.text)
        self.assertIn("<SIM_1>", res.text)
        self.assertEqual(Redactor.restore(res.text, res.mapping), text)

    def test_person_and_address_edge_cases(self) -> None:
        # Ordinary chat "jalan" must NOT trigger ADDRESS.
        self.assertEqual(self.redactor.detect("Saya di jalan pulang, nanti kabari"), [])
        self.assertEqual(self.redactor.detect("Besok jalan jalan ke taman, ya"), [])
        self.assertEqual(self.redactor.detect("Nama saya tidak ada di daftar"), [])

        # Capitalized Jalan, Jl., or Alamat: label MUST trigger ADDRESS.
        for addr_text in (
            "Rumah di Jalan Merdeka No. 10",
            "Alamat: jalan melati 5",
        ):
            spans = self.redactor.detect(addr_text)
            self.assertEqual([s.entity_type for s in spans], [EntityType.ADDRESS])

        # Person labels: Nama saya, Nama: lowercase, and 5-word names.
        for person_text, expected_name in (
            ("Nama saya Budi Santoso", "Budi Santoso"),
            ("Nama: budi santoso", "budi santoso"),
            ("Nama: Raden Mas Aryo Budi Santoso", "Raden Mas Aryo Budi Santoso"),
        ):
            spans = self.redactor.detect(person_text)
            self.assertEqual([s.entity_type for s in spans], [EntityType.PERSON])
            self.assertEqual(spans[0].text, expected_name)

    def test_rejects_false_positives_and_17_digit_nik(self) -> None:
        text = (
            "Resi 9999999999999999, 17 digit 32730115089900019, "
            "order ORD08123456789, plat palsu OK 123 GO, A 1 B, "
            "NPWP nol 00.000.000.0-000.000, email rusak a@-example.com a@b..com."
        )
        self.assertEqual(self.redactor.detect(text), [])

    def test_hash_mode_requires_key_and_uses_hmac(self) -> None:
        with self.assertRaises(ValueError):
            self.redactor.redact("HP 081234567890", mode=RedactionMode.HASH)

        key = Redactor.generate_ephemeral_key()
        keyed = Redactor(hmac_key=key)
        h1 = keyed.redact("HP 081234567890", mode=RedactionMode.HASH)
        h2 = keyed.redact("HP +62 812-3456-7890", mode=RedactionMode.HASH)
        # Canonical phone values hash identically with the same key, with 32-hex (128-bit) digest.
        self.assertEqual(h1.text, h2.text)
        self.assertRegex(h1.text, r"^HP <PHONE:[a-f0-9]{32}>$")

        other = Redactor(hmac_key="different-secret-key")
        h3 = other.redact("HP 081234567890", mode=RedactionMode.HASH)
        self.assertNotEqual(h1.text, h3.text)

    def test_mask_and_tag_modes(self) -> None:
        text = "Email: ani@kampus.ac.id, HP 081234567890, plat B 1234 ABC"
        masked = self.redactor.redact(text, mode=RedactionMode.MASK)
        self.assertIn("a***@***", masked.text)
        self.assertIn("**********90", masked.text)
        self.assertIn("* **** **", masked.text)
        self.assertNotIn("kampus.ac.id", masked.text)
        self.assertNotIn("0812", masked.text)

        tagged = self.redactor.redact(text, mode=RedactionMode.TAG)
        self.assertEqual(tagged.text, "Email: [EMAIL], HP [PHONE], plat [PLATE]")

    def test_strict_validation_prevents_silent_failures(self) -> None:
        with self.assertRaises(TypeError):
            Redactor(enabled_entities="NIK")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.redactor.redact("hello", mode="xyz")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.redactor.redact("hello", mode=None)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            Redactor(hmac_key="")
        with self.assertRaises(ValueError):
            Redactor(hmac_key="a")
        with self.assertRaises(ValueError):
            Redactor(hmac_key=b"short-key-15byt")

    def test_placeholder_collision_and_case_insensitive_restore(self) -> None:
        raw = "Literal <NIK_1> sudah ada, lalu NIK asli 3273011508990001."
        res = self.redactor.redact(raw, mode=RedactionMode.PLACEHOLDER)
        self.assertEqual(res.text, "Literal <NIK_1> sudah ada, lalu NIK asli <NIK_2>.")
        # Simulate LLM lowercasing placeholder.
        lowered_reply = res.text.replace("<NIK_2>", "<nik_2>")
        self.assertEqual(Redactor.restore(lowered_reply, res.mapping), raw)

        # Lowercase literal placeholder in raw text must also prevent collision.
        raw_lower = "Literal <nik_1> sudah ada, lalu NIK asli 3273011508990001."
        res_lower = self.redactor.redact(raw_lower, mode=RedactionMode.PLACEHOLDER)
        self.assertEqual(
            res_lower.text,
            "Literal <nik_1> sudah ada, lalu NIK asli <NIK_2>.",
        )
        self.assertEqual(Redactor.restore(res_lower.text, res_lower.mapping), raw_lower)

    def test_repr_never_leaks_raw_pii(self) -> None:
        secret_nik = "3273015508990001"
        res = self.redactor.redact(f"NIK {secret_nik}")
        self.assertNotIn(secret_nik, repr(res))
        self.assertNotIn(secret_nik, repr(res.spans[0]))

    def test_resolve_overlaps_scales_linearithmically(self) -> None:
        spans = [
            Span(i * 10, i * 10 + 5, EntityType.EMAIL, f"u{i}@x.id", priority=100)
            for i in range(6000)
        ]
        t0 = time.perf_counter()
        resolved = resolve_overlaps(spans)
        elapsed = time.perf_counter() - t0
        self.assertEqual(len(resolved), 6000)
        self.assertLess(elapsed, 0.5)

    def test_multi_segment_comma_addresses(self) -> None:
        cases = [
            (
                "Alamat: Jl. Merdeka No. 10, RT 01/RW 02, Jakarta Selatan, HP 081234567890",
                [
                    (EntityType.ADDRESS, "Jl. Merdeka No. 10, RT 01/RW 02, Jakarta Selatan"),
                    (EntityType.PHONE, "081234567890"),
                ],
            ),
            (
                "Jl. Sudirman Kav. 21, Jakarta Pusat 10220, email budi@example.com",
                [
                    (EntityType.ADDRESS, "Jl. Sudirman Kav. 21, Jakarta Pusat 10220"),
                    (EntityType.EMAIL, "budi@example.com"),
                ],
            ),
            (
                "Alamat: jalan melati 5, jakarta selatan",
                [(EntityType.ADDRESS, "jalan melati 5, jakarta selatan")],
            ),
            (
                "Alamat: jalan melati 5, tolong segera diproses",
                [(EntityType.ADDRESS, "jalan melati 5")],
            ),
            ("Saya di jalan pulang, nanti kabari", []),
            ("Besok jalan jalan ke taman, ya", []),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                got = [(s.entity_type, s.text) for s in self.redactor.detect(text)]
                self.assertEqual(got, expected)

    def test_same_clause_context_isolation(self) -> None:
        cases = [
            ("Saya tidak punya NPWP. Nomor resi 123456789012345", []),
            ("Nomor resi 123456789012345. Ini bukan NPWP", []),
            ("NPWP, 123456789012345", [(EntityType.NPWP, "123456789012345")]),
            ("NPWP:\n123456789012345", [(EntityType.NPWP, "123456789012345")]),
            ("No. KK 3273011508990001", [(EntityType.KK, "3273011508990001")]),
            ("rek BCA, 1234567890", [(EntityType.BANK_ACCOUNT, "1234567890")]),
            ("123456789012345 adalah NPWP saya", [(EntityType.NPWP, "123456789012345")]),
            ("npwpnya 123456789012345", [(EntityType.NPWP, "123456789012345")]),
            ("Saya tidak punya rekening. Nomor resi 1234567890", []),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                got = [(s.entity_type, s.text) for s in self.redactor.detect(text)]
                self.assertEqual(got, expected)

    def test_residual_nik17_passport_lowercase_and_phone_extension(self) -> None:
        self.assertEqual(
            [(s.entity_type, s.text) for s in self.redactor.detect("NIK 32730115089900019")],
            [(EntityType.NIK, "32730115089900019")],
        )
        self.assertEqual(
            [(s.entity_type, s.text) for s in self.redactor.detect("No KK 32730115089900022")],
            [(EntityType.KK, "32730115089900022")],
        )
        self.assertEqual(self.redactor.detect("Nomor resi 32730115089900019"), [])
        self.assertEqual(
            [(s.entity_type, s.text) for s in self.redactor.detect("paspor x123456")],
            [(EntityType.PASSPORT, "x123456")],
        )
        for text, expected in (
            ("HP 0812-3456-7890-1234", [(EntityType.PHONE, "0812-3456-7890-1234")]),
            ("telp 021-5550199 ext 42", [(EntityType.PHONE, "021-5550199 ext 42")]),
            ("hubungi 08123456789 ext 12", [(EntityType.PHONE, "08123456789 ext 12")]),
            ("telp (021) 5550199 ext. 42", [(EntityType.PHONE, "(021) 5550199 ext. 42")]),
            ("0812 ext 123", []),
        ):
            with self.subTest(text=text):
                self.assertEqual(
                    [(s.entity_type, s.text) for s in self.redactor.detect(text)],
                    expected,
                )


if __name__ == "__main__":
    unittest.main()
