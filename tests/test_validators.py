"""Unit tests for domain-specific Indonesian PII validators."""

import unittest

from indo_sanitizer.validators import (
    digits_only,
    is_valid_email,
    is_valid_luhn,
    is_valid_nik,
    is_valid_npwp,
    is_valid_phone,
    is_valid_plate,
)


class TestValidators(unittest.TestCase):
    def test_valid_male_and_female_nik(self) -> None:
        self.assertTrue(is_valid_nik("3273011508990001"))  # 15-08-99 (male)
        self.assertTrue(is_valid_nik("3273015508990001"))  # 15-08-99 (female: 15 + 40 = 55)
        self.assertTrue(is_valid_nik("3171022902000002"))  # 29-02-2000 (leap year)
        self.assertTrue(is_valid_nik("3273 0115 0899 0001", allow_separators=True))
        self.assertTrue(is_valid_nik("327301-150899-0001", allow_separators=True))
        self.assertTrue(is_valid_nik("327301.150899.0001", allow_separators=True))

    def test_invalid_nik_cases_and_unicode_digits(self) -> None:
        self.assertFalse(is_valid_nik("9999991508990001"))  # invalid province 99
        self.assertFalse(is_valid_nik("1234567890123456"))  # day 78 - 40 = 38 (invalid)
        self.assertFalse(is_valid_nik("3273013002000001"))  # Feb 30 does not exist
        self.assertFalse(is_valid_nik("3273011508990000"))  # zero sequence number
        self.assertFalse(is_valid_nik("0973011508990001"))  # invalid province < 11
        self.assertFalse(is_valid_nik("327301150899001"))   # 15 digits
        # Non-ASCII digits (superscript / Arabic-Indic) must fail cleanly without crashing.
        self.assertFalse(is_valid_nik("327301150899000²"))
        self.assertFalse(is_valid_nik("٣٢٧٣٠١١٥٠٨٩٩٠٠٠١"))

    def test_luhn_checksum_and_unicode(self) -> None:
        self.assertTrue(is_valid_luhn("4532-0151-1283-0366"))
        self.assertFalse(is_valid_luhn("4532-0151-1283-0367"))
        self.assertFalse(is_valid_luhn("0000000000000000"))
        self.assertFalse(is_valid_luhn("12345"))
        self.assertFalse(is_valid_luhn("453201511283036²"))
        self.assertEqual(digits_only("a1b²c٠"), "1")

    def test_npwp_email_phone_and_plate_validators(self) -> None:
        self.assertTrue(is_valid_npwp("12.345.678.9-012.345"))
        self.assertFalse(is_valid_npwp("00.000.000.0-000.000"))

        self.assertTrue(is_valid_email("budi.santoso@example.co.id"))
        self.assertFalse(is_valid_email("a@-example.com"))
        self.assertFalse(is_valid_email("a@b..com"))

        self.assertTrue(is_valid_phone("+62 (812) 3456-7890"))
        self.assertTrue(is_valid_phone("0274-555019"))
        self.assertTrue(is_valid_phone("0341-5550199"))
        self.assertFalse(is_valid_phone("080123456789"))  # 080 is not a valid mobile prefix

        self.assertTrue(is_valid_plate("B", "1234", "ABC"))
        self.assertFalse(is_valid_plate("OK", "123", "GO"))
        self.assertFalse(is_valid_plate("A", "1", "B", has_context=False))
        self.assertTrue(is_valid_plate("A", "1", "B", has_context=True))
        self.assertTrue(is_valid_plate("B", "1234", "", has_context=True))


if __name__ == "__main__":
    unittest.main()
