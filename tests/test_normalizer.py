"""Unit tests for Indonesian informal text normalizer."""

import unittest

from indo_sanitizer import IndonesianNormalizer


class TestIndonesianNormalizer(unittest.TestCase):
    def setUp(self) -> None:
        self.normalizer = IndonesianNormalizer()

    def test_slang_and_punctuation_normalization(self) -> None:
        raw = "Yg bgt gpp kok, sy otw skrg utk cek brg tsb!"
        norm = self.normalizer.normalize(raw)
        self.assertEqual(
            norm,
            "Yang banget tidak apa-apa kok, saya dalam perjalanan sekarang untuk cek barang "
            "tersebut!",
        )

    def test_preserves_meaning_case_and_whitespace(self) -> None:
        # Ambiguous abbreviations (Dr., km, lg) and register pronouns must remain intact.
        self.assertEqual(
            self.normalizer.normalize("Dr. Budi lari 5 km lalu makan lg"),
            "Dr. Budi lari 5 km lalu makan lg",
        )
        # ALL CAPS and indentation/tabs/double spaces must be preserved.
        self.assertEqual(
            self.normalizer.normalize("  YG   MAAAAF\t\tbgt"),
            "  YANG   MAAF\t\tbanget",
        )

    def test_elongation_and_hyphen_clitics(self) -> None:
        self.assertEqual(self.normalizer.normalize("bangeeeettt"), "banget")
        self.assertEqual(self.normalizer.normalize("maaaaf ya"), "maaf ya")
        self.assertEqual(self.normalizer.normalize("saat ini"), "saat ini")
        self.assertEqual(self.normalizer.normalize("yg-nya msh ada"), "yang-nya masih ada")

    def test_number_reduplication(self) -> None:
        self.assertEqual(
            self.normalizer.normalize("jalan2 sm teman2nya buku2an ke2 kali"),
            "jalan-jalan sm teman-temannya buku-bukuan ke2 kali",
        )

    def test_placeholders_are_untouched(self) -> None:
        raw = "Tlg cek NIK <NIK_1> dan HP <PHONE_1> krn blm masuk [EMAIL]!"
        norm = self.normalizer.normalize(raw)
        self.assertEqual(
            norm,
            "Tolong cek NIK <NIK_1> dan HP <PHONE_1> karena belum masuk [EMAIL]!",
        )

    def test_extra_slang_and_opt_in_pronouns(self) -> None:
        custom = IndonesianNormalizer(
            extra_slang={"santuy": "santai"},
            normalize_pronouns=True,
        )
        self.assertEqual(custom.normalize("gue santuy aja"), "saya santai saja")


if __name__ == "__main__":
    unittest.main()
