"""Domain-specific validators for Indonesian PII formats."""

from __future__ import annotations

import datetime
import re


def digits_only(value: str) -> str:
    """Return only ASCII decimal digits from a string."""
    return "".join(ch for ch in value if ch.isdigit())


def is_valid_nik(value: str) -> bool:
    """Validate an Indonesian 16-digit NIK (Nomor Induk Kependudukan).

    Structure: PPKKCC-DDMMYY-SSSS
      - PP (0..2): Province code (11..99)
      - KK (2..4): Regency/City code (>= 01)
      - CC (4..6): District code (>= 01)
      - DDMMYY (6..12): Birth date; female applicants add 40 to DD.
      - SSSS (12..16): Registration sequence (0001..9999)
    """
    if len(value) != 16 or not value.isdigit():
        return False

    prov = int(value[0:2])
    kab = int(value[2:4])
    kec = int(value[4:6])
    if not (11 <= prov <= 99) or kab < 1 or kec < 1:
        return False

    day = int(value[6:8])
    month = int(value[8:10])
    year_two_digits = int(value[10:12])
    seq = int(value[12:16])

    if seq == 0:
        return False

    # Indonesian e-KTP encoding adds 40 to the birth day for females.
    if day > 40:
        day -= 40

    if not (1 <= day <= 31) or not (1 <= month <= 12):
        return False

    # Validate calendar day against both 19xx and 20xx (handles Feb 29 accurately).
    valid_date = False
    for century in (1900, 2000):
        try:
            datetime.date(century + year_two_digits, month, day)
            valid_date = True
            break
        except ValueError:
            continue

    return valid_date


def is_valid_luhn(value: str) -> bool:
    """Validate a payment card number using the Luhn checksum."""
    digits = digits_only(value)
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated sequences such as 0000000000000000.
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def has_context_keyword(
    text: str,
    start: int,
    keywords: tuple[str, ...],
    window: int = 32,
) -> bool:
    """Check whether any context keyword appears shortly before `start`."""
    prefix = text[max(0, start - window) : start].lower()
    return any(re.search(rf"\b{re.escape(kw)}\b", prefix) for kw in keywords)
