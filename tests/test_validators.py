"""Unit tests for domain-specific Indonesian PII validators."""

import unittest

from indo_sanitizer.validators import is_valid_luhn, is_valid_nik


class TestValidators(unittest.TestCase):
    def test_valid_male_and_female_nik(self) -> None:
        self.assertTrue(is_valid_nik("3273011508990001"))  # 15-08-99 (male)
        self.assertTrue(is_valid_nik("3273015508990001"))  # 15-08-99 (female: 15 + 40 = 55)
        self.assertTrue(is_valid_nik("3171022902000002"))  # 29-02-2000 (leap year)

    def test_invalid_nik_cases(self) -> None:
        self.assertFalse(is_valid_nik("1234567890123456"))  # day 78 - 40 = 38 (invalid)
        self.assertFalse(is_valid_nik("3273013002000001"))  # Feb 30 does not exist
        self.assertFalse(is_valid_nik("3273011508990000"))  # zero sequence number
        self.assertFalse(is_valid_nik("0973011508990001"))  # invalid province < 11
        self.assertFalse(is_valid_nik("327301150899001"))   # 15 digits

    def test_luhn_checksum(self) -> None:
        self.assertTrue(is_valid_luhn("4532-0151-1283-0366"))
        self.assertFalse(is_valid_luhn("4532-0151-1283-0367"))
        self.assertFalse(is_valid_luhn("0000000000000000"))
        self.assertFalse(is_valid_luhn("12345"))


if __name__ == "__main__":
    unittest.main()
