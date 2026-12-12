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
            "Yang banget tidak apa-apa kok, saya dalam perjalanan sekarang untuk cek barang tersebut!",
        )

    def test_elongation_collapsing_preserves_valid_double_vowels(self) -> None:
        self.assertEqual(self.normalizer.normalize("bangeeeettt"), "banget")
        self.assertEqual(self.normalizer.normalize("maaaaf ya"), "maaf ya")
        self.assertEqual(self.normalizer.normalize("saat ini"), "saat ini")

    def test_number_reduplication(self) -> None:
        self.assertEqual(
            self.normalizer.normalize("jalan2 sm teman2nya ke2 kali"),
            "jalan-jalan sama teman-temannya ke2 kali",
        )

    def test_placeholders_are_untouched(self) -> None:
        raw = "Tlg cek NIK <NIK_1> dan HP <PHONE_1> krn blm masuk [EMAIL]!"
        norm = self.normalizer.normalize(raw)
        self.assertEqual(
            norm,
            "Tolong cek NIK <NIK_1> dan HP <PHONE_1> karena belum masuk [EMAIL]!",
        )


if __name__ == "__main__":
    unittest.main()
