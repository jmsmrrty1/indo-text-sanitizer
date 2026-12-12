"""Domain-specific validators and canonicalizers for Indonesian PII formats."""

from __future__ import annotations

import datetime
import re

from .types import EntityType

_ASCII_DIGITS = frozenset("0123456789")

# Invisible / zero-width characters commonly used to evade naive regexes.
_ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad")

# Official 2-digit Kemendagri/BPS Indonesian province codes (38 provinces).
VALID_PROVINCE_CODES = frozenset(
    {
        11, 12, 13, 14, 15, 16, 17, 18, 19, 21,
        31, 32, 33, 34, 35, 36,
        51, 52, 53,
        61, 62, 63, 64, 65,
        71, 72, 73, 74, 75, 76,
        81, 82,
        91, 92, 93, 94, 95, 96,
    }
)

# Official Indonesian vehicle license plate regional prefixes.
VALID_PLATE_PREFIXES = frozenset(
    {
        "A", "B", "D", "E", "F", "G", "H", "K", "L", "M", "N", "P", "R", "S", "T", "W", "Z",
        "AA", "AB", "AD", "AE", "AG",
        "BA", "BB", "BD", "BE", "BG", "BH", "BK", "BL", "BM", "BN", "BP",
        "CC", "CD",
        "DA", "DB", "DC", "DD", "DE", "DG", "DH", "DK", "DL", "DM", "DN", "DP", "DR", "DT", "DW",
        "EA", "EB", "ED",
        "KB", "KH", "KT", "KU",
        "PA", "PB",
    }
)

_EMAIL_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_CLAUSE_BOUNDARY_RE = re.compile(r"(?:;+|\.\s+(?=[A-Z0-9]))")
_PHONE_WORD_EXT_RE = re.compile(r"[\s.-]*(?:ext\.?|x)[\s.-]*\d{1,5}$", re.IGNORECASE)
_PHONE_HYPHEN_EXT_RE = re.compile(r"-\d{1,5}$")


def is_ascii_digits(value: str) -> bool:
    """Return True if `value` is non-empty and contains only ASCII 0-9 digits."""
    return bool(value) and all(ch in _ASCII_DIGITS for ch in value)


def digits_only(value: str) -> str:
    """Return only ASCII decimal digits (0-9) from a string."""
    return "".join(ch for ch in value if ch in _ASCII_DIGITS)


def strip_zero_width_with_map(text: str) -> tuple[str, list[int]]:
    """Strip zero-width characters and return `(cleaned_text, orig_index_map)`."""
    cleaned_chars: list[str] = []
    index_map: list[int] = []
    for idx, ch in enumerate(text):
        if ch in _ZERO_WIDTH_CHARS:
            continue
        cleaned_chars.append(ch)
        index_map.append(idx)
    return "".join(cleaned_chars), index_map


def is_valid_nik(value: str, *, allow_separators: bool = False) -> bool:
    """Validate an Indonesian 16-digit NIK (Nomor Induk Kependudukan).

    Structure: PPKKCC-DDMMYY-SSSS
      - PP (0..2): Official Kemendagri province code
      - KK (2..4): Regency/City code (01..99)
      - CC (4..6): District code (01..99)
      - DDMMYY (6..12): Birth date; female applicants add 40 to DD.
      - SSSS (12..16): Registration sequence (0001..9999)
    """
    if allow_separators:
        if not all(ch in _ASCII_DIGITS or ch in " -." for ch in value):
            return False
        digits = digits_only(value)
    else:
        if not is_ascii_digits(value):
            return False
        digits = value

    if len(digits) != 16:
        return False

    prov = int(digits[0:2])
    kab = int(digits[2:4])
    kec = int(digits[4:6])
    if prov not in VALID_PROVINCE_CODES or kab < 1 or kec < 1:
        return False

    day = int(digits[6:8])
    month = int(digits[8:10])
    year_two_digits = int(digits[10:12])
    seq = int(digits[12:16])

    if seq == 0:
        return False

    # Indonesian e-KTP encoding adds 40 to the birth day for females.
    if day > 40:
        day -= 40

    if not (1 <= day <= 31) or not (1 <= month <= 12):
        return False

    for century in (1900, 2000):
        try:
            datetime.date(century + year_two_digits, month, day)
            return True
        except ValueError:
            continue
    return False


def _matches_card_iin(digits: str) -> bool:
    """Return True if digits match standard Visa/MC/Amex/JCB/Discover/UnionPay BINs."""
    n = len(digits)
    if digits.startswith("4") and n in (13, 16, 19):
        return True
    if n == 15 and digits[:2] in ("34", "37"):
        return True
    if n == 16:
        p2 = int(digits[:2])
        p4 = int(digits[:4])
        if 51 <= p2 <= 55 or 2221 <= p4 <= 2720 or 3528 <= p4 <= 3589:
            return True
    if n in (16, 17, 18, 19) and (
        digits.startswith("6011")
        or digits.startswith("62")
        or digits.startswith("65")
        or digits[:3] in ("644", "645", "646", "647", "648", "649")
    ):
        return True
    return False


def is_valid_luhn(value: str, *, require_iin: bool = False) -> bool:
    """Validate a payment card number using the Luhn checksum (ASCII digits only)."""
    if not value or not all(ch in _ASCII_DIGITS or ch in " -" for ch in value):
        return False
    digits = digits_only(value)
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    if require_iin and not _matches_card_iin(digits):
        return False

    total = 0
    for idx, ch in enumerate(digits[::-1]):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_valid_npwp(value: str) -> bool:
    """Validate 15-digit or 16-digit NPWP format beyond trivial all-zero strings."""
    if not value or not all(ch in _ASCII_DIGITS or ch in ".- " for ch in value):
        return False
    digits = digits_only(value)
    if len(digits) not in (15, 16):
        return False
    if len(set(digits)) == 1:
        return False
    if digits[:2] == "00":
        return False
    if len(digits) == 15 and digits[10:13] == "000":
        return False
    return True


def is_valid_email(value: str) -> bool:
    """Validate RFC-like email structure rejecting consecutive dots or bad domain labels."""
    if "@" not in value or ".." in value:
        return False
    local, domain = value.split("@", 1)
    if not local or local.startswith(".") or local.endswith("."):
        return False
    labels = domain.split(".")
    if len(labels) < 2 or len(labels[-1]) < 2 or not labels[-1].isalpha():
        return False
    return all(_EMAIL_LABEL_RE.match(label) is not None for label in labels)


def is_valid_phone(value: str) -> bool:
    """Validate Indonesian mobile (08[1-9]...) or landline (0[2-7,9]...) numbers."""
    if not value:
        return False
    # Always strip word extensions (ext/x); strip trailing -NNNN only when over max length.
    base_value = _PHONE_WORD_EXT_RE.sub("", value)
    if len(digits_only(base_value)) > 13:
        hyphen_stripped = _PHONE_HYPHEN_EXT_RE.sub("", base_value)
        if hyphen_stripped != base_value:
            base_value = hyphen_stripped

    if not all(ch in _ASCII_DIGITS or ch in "+() -." for ch in base_value):
        return False
    digits = digits_only(base_value)
    if digits.startswith("62"):
        national = "0" + digits[2:]
    elif digits.startswith("0"):
        national = digits
    else:
        return False

    if national.startswith("08"):
        # Indonesian mobile prefixes are 081..089, 10 to 13 national digits.
        return 10 <= len(national) <= 13 and national[2] != "0"

    # Indonesian landline area codes start with 02..07 or 09 (never 00/01/08).
    if 9 <= len(national) <= 12 and national[1] in "2345679":
        return True
    return False


def is_valid_plate(
    prefix: str,
    digits: str,
    suffix: str,
    *,
    has_context: bool = False,
) -> bool:
    """Validate Indonesian license plate parts."""
    up_prefix = prefix.upper()
    if up_prefix not in VALID_PLATE_PREFIXES:
        return False
    if not is_ascii_digits(digits) or not (1 <= len(digits) <= 4):
        return False
    if not suffix:
        return has_context
    if not suffix.isalpha() or not (1 <= len(suffix) <= 3):
        return False
    # Single-digit + single-letter (e.g. "A 1 B") is noisy without plate context.
    if len(digits) == 1 and len(suffix) == 1 and not has_context:
        return False
    return True


def has_context_keyword(
    text: str,
    start: int,
    end: int,
    keywords: tuple[str, ...],
    before_window: int = 64,
    after_window: int = 24,
    *,
    same_clause: bool = False,
    split_commas: bool = False,
) -> bool:
    """Check whether any context keyword appears near `[start, end)`."""
    before = text[max(0, start - before_window) : start]
    after = text[end : min(len(text), end + after_window)]
    if same_clause:
        before = _CLAUSE_BOUNDARY_RE.split(before)[-1]
        after = _CLAUSE_BOUNDARY_RE.split(after)[0]
    if split_commas:
        before = before.rsplit(",", 1)[-1]
        after = after.split(",", 1)[0]
    snippet = f"{before} {after}".lower()
    for kw in keywords:
        # Allow Indonesian possessive suffixes such as "npwpnya" or "ktp-nya".
        if re.search(rf"\b{re.escape(kw)}(?:-?(?:nya|ku|mu))?\b", snippet):
            return True
    return False


def canonicalize_entity(entity_type: EntityType, raw: str) -> str:
    """Return a canonical representation for deduplication and HMAC hashing."""
    if entity_type == EntityType.EMAIL:
        return raw.strip().lower()

    if entity_type == EntityType.PHONE:
        digits = digits_only(raw)
        if digits.startswith("0"):
            return "62" + digits[1:]
        return digits

    if entity_type in (
        EntityType.NIK,
        EntityType.KK,
        EntityType.NPWP,
        EntityType.BANK_CARD,
        EntityType.BANK_ACCOUNT,
        EntityType.BPJS,
        EntityType.SIM,
    ):
        return digits_only(raw)

    if entity_type == EntityType.PLATE:
        cleaned = re.sub(r"[.\s]+", " ", raw.strip().upper())
        m = re.match(r"^([A-Z]{1,2})\s*(\d{1,4})\s*([A-Z]{0,3})$", cleaned)
        if m:
            parts = [p for p in m.groups() if p]
            return " ".join(parts)
        return cleaned

    return " ".join(raw.strip().split()).lower()
