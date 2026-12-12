"""Unit tests for Indonesian PII Redactor."""

import unittest

from indo_sanitizer import EntityType, RedactionMode, Redactor


class TestRedactor(unittest.TestCase):
    def setUp(self) -> None:
        self.redactor = Redactor()

    def test_detects_indonesian_entities_and_restores(self) -> None:
        text = (
            "Halo, NIK saya 3273015508990001, NPWP 12.345.678.9-012.345, "
            "hubungi +62 812-3456-7890 atau budi@example.co.id. "
            "Plat motor B 1234 ABC. Hubungi lagi +62 812-3456-7890."
        )
        result = self.redactor.redact(text, mode=RedactionMode.PLACEHOLDER)

        self.assertIn("<NIK_1>", result.text)
        self.assertIn("<NPWP_1>", result.text)
        self.assertIn("<PHONE_1>", result.text)
        self.assertIn("<EMAIL_1>", result.text)
        self.assertIn("<PLATE_1>", result.text)
        # Same phone number should reuse the same placeholder token.
        self.assertEqual(result.text.count("<PHONE_1>"), 2)
        self.assertNotIn("<PHONE_2>", result.text)

        restored = Redactor.restore(result.text, result.mapping)
        self.assertEqual(restored, text)

    def test_rejects_random_16_digit_non_nik(self) -> None:
        text = "Nomor resi pengiriman paket adalah 9999999999999999 ya kak."
        spans = self.redactor.detect(text)
        self.assertEqual(spans, [])

    def test_mask_hash_and_tag_modes(self) -> None:
        text = "Email: ani@kampus.ac.id dan HP 081234567890"
        masked = self.redactor.redact(text, mode=RedactionMode.MASK)
        self.assertIn("a***@kampus.ac.id", masked.text)
        self.assertIn("0812******90", masked.text)

        hashed = self.redactor.redact(text, mode=RedactionMode.HASH)
        self.assertIn("<EMAIL:", hashed.text)
        self.assertIn("<PHONE:", hashed.text)

        tagged = self.redactor.redact(text, mode=RedactionMode.TAG)
        self.assertEqual(tagged.text, "Email: [EMAIL] dan HP [PHONE]")

    def test_entity_filtering(self) -> None:
        only_email = Redactor(enabled_entities=[EntityType.EMAIL])
        res = only_email.redact("NIK 3273011508990001 email test@example.com")
        self.assertIn("3273011508990001", res.text)
        self.assertIn("<EMAIL_1>", res.text)

    def test_restore_does_not_collide_prefix_keys(self) -> None:
        mapping = {"<NIK_1>": "FIRST", "<NIK_10>": "TENTH"}
        restored = Redactor.restore("A: <NIK_1>, B: <NIK_10>", mapping)
        self.assertEqual(restored, "A: FIRST, B: TENTH")


if __name__ == "__main__":
    unittest.main()
