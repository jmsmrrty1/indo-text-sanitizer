"""Indonesian PII redactor with O(n log n) overlap resolution and HMAC hashing."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable

from .types import EntityType, RedactionMode, RedactionResult, Span
from .validators import (
    canonicalize_entity,
    digits_only,
    has_context_keyword,
    is_valid_email,
    is_valid_luhn,
    is_valid_nik,
    is_valid_npwp,
    is_valid_phone,
    is_valid_plate,
    strip_zero_width_with_map,
)

# Digit/identifier patterns (applied on zero-width-stripped text)
_NIK_CONTIGUOUS_RE = re.compile(r"(?<!\d)\d{16}(?!\d)")
_NIK_17_RE = re.compile(r"(?<!\d)\d{17}(?!\d)")
_NIK_SEP_RE = re.compile(
    r"(?<!\d)(?:\d{4}[\s.-]\d{4}[\s.-]\d{4}[\s.-]\d{4}"
    r"|\d{6}[\s.-]\d{6}[\s.-]\d{4})(?!\d)"
)
_NPWP_FORMATTED_RE = re.compile(
    r"(?<!\d)\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\d)"
)
_NPWP_RAW_RE = re.compile(r"(?<!\d)\d{15,16}(?!\d)")
_BANK_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)")
_BANK_ACCOUNT_RE = re.compile(r"(?<!\d)\d(?:[\s-]?\d){8,15}(?!\d)")
_BPJS_RE = re.compile(r"(?<!\d)(?:\d{11}|\d{13})(?!\d)")
_SIM_RE = re.compile(
    r"(?<!\d)(?:\d{4}[\s.-]?\d{4}[\s.-]?\d{4,6}|\d{12,14})(?!\d)"
)
_PASSPORT_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{1,2}\s?\d{6,7}(?![A-Za-z0-9])")

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_PHONE_MOBILE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+62|62|0)[\s.-]*\(?\s*8\d{1,3}\s*\)?"
    r"(?:[\s.-]*\d){7,10}(?:-\d{1,5}|[\s.-]*(?:ext\.?|x)[\s.-]*\d{1,5})?(?!\d)",
    re.IGNORECASE,
)
_PHONE_LANDLINE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\(\s*0[2-79]\d{1,2}\s*\)"
    r"|(?:\+62|62|0)[\s.-]?[2-79]\d{1,2})[\s.-]*\d(?:[\s.-]*\d){5,8}"
    r"(?:-\d{1,5}|[\s.-]*(?:ext\.?|x)[\s.-]*\d{1,5})?(?!\d)",
    re.IGNORECASE,
)
_PLATE_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z]{1,2})[\s.]*(\d{1,4})[\s.]*([A-Za-z]{1,3})?"
    r"(?![A-Za-z0-9])"
)

# Strictly context-labeled Person & Address patterns (explicit pre-filter only).
_PERSON_STOP = r"(?!(?:Jl|Jalan|Alamat|No|NIK|KTP|NPWP|BPJS|HP|Email|Telp)\b)"
_PERSON_STOP_CI = (
    r"(?!(?:jl|jalan|alamat|no|nik|ktp|npwp|bpjs|hp|email|telp|dan|di|ke|dari)\b)"
)
_PERSON_CAP_WORD = rf"{_PERSON_STOP}[A-Z][a-zA-Z'.-]+"
_PERSON_ANY_WORD = rf"{_PERSON_STOP_CI}[A-Za-z][a-zA-Z'.-]+"
_PERSON_LABEL = r"(?:\bNama(?:\s+(?:Lengkap|saya|aku))?\b|\ba\.?n\.?|\bAtas\s+[Nn]ama\b)"
_PERSON_COLON_RE = re.compile(
    rf"{_PERSON_LABEL}\s*:\s*({_PERSON_ANY_WORD}(?:\s+{_PERSON_ANY_WORD}){{0,5}})"
)
_PERSON_CAP_RE = re.compile(
    rf"{_PERSON_LABEL}\s+({_PERSON_CAP_WORD}(?:\s+{_PERSON_CAP_WORD}){{0,5}})"
)
_ADDR_TAIL_STOP = (
    r"(?=[,;\r\n]|$|,?\s+(?:hp|telp|tlp|email|nik|ktp|npwp|bpjs|kk|rek|"
    r"rekening|plat|no\.?\s*(?:hp|telp|rek|nik|ktp|bpjs|kk))\b)"
)
_ADDR_SEGMENT = (
    r"(?:RT\.?\s*\d{1,3}(?:\s*/\s*RW\.?\s*\d{1,3})?|RW\.?\s*\d{1,3}"
    r"|(?:Kelurahan|Kel\.|Kecamatan|Kec\.|Kota|Kabupaten|Kab\.|Provinsi)\s+[^,;\r\n]+?"
    r"|(?-i:[A-Z])[A-Za-z.-]+(?:\s+(?-i:[A-Z])[A-Za-z.-]+){0,2}(?:\s+\d{5})?"
    r"|\d{5})"
)
_ADDR_CONT = rf"(?:,\s*{_ADDR_SEGMENT})*"
_ADDR_CONT_LABELED = (
    rf"(?:,\s*(?:{_ADDR_SEGMENT}"
    r"|(?-i:[a-z])[a-z.-]+(?:\s+(?-i:[a-z])[a-z.-]+)?(?:\s+\d{5})?))*"
)
_ADDRESS_PREFIX_RE = re.compile(
    rf"(?:\b[Jj][Ll]\.?\s+[^\r\n,;]+?|\b[Jj]alan\s+[A-Z][^\r\n,;]*?)"
    rf"{_ADDR_CONT}{_ADDR_TAIL_STOP}"
)
_ADDRESS_LABELED_RE = re.compile(
    rf"\bAlamat(?:\s+Lengkap)?\s*:\s*([^\r\n,;]+?{_ADDR_CONT_LABELED}){_ADDR_TAIL_STOP}",
    re.IGNORECASE,
)

_EXISTING_PLACEHOLDER_RE = re.compile(r"<([A-Za-z_]+)_(\d+)>")

_NIK_CONTEXT = ("nik", "ktp", "ektp", "e-ktp", "identitas")
_KK_CONTEXT = ("kk", "kartu keluarga", "no kk", "nokk")
_NPWP_CONTEXT = ("npwp", "pajak")
_CARD_CONTEXT = ("kartu", "card", "visa", "mastercard", "debit", "kredit", "cc")
_BANK_ACCT_CONTEXT = (
    "rek", "rekening", "norek", "no rek", "bca", "bri", "mandiri",
    "bni", "bsi", "cimb", "btn", "danamon", "permata", "jago", "seabank",
)
_BPJS_CONTEXT = ("bpjs", "kis", "jkn", "bpjstk", "ketenagakerjaan")
_PASSPORT_CONTEXT = ("paspor", "passport")
_SIM_CONTEXT = ("sim", "surat izin mengemudi")
_PLATE_CONTEXT = ("plat", "nopol", "no pol", "nomor polisi", "mobil", "motor")


def resolve_overlaps(spans: Iterable[Span]) -> list[Span]:
    """Select non-overlapping spans in O(n log n) via coordinate-compressed segment tree."""
    span_list = list(spans)
    if not span_list:
        return []

    coords = sorted({s.start for s in span_list} | {s.end for s in span_list})
    coord_idx = {pos: i for i, pos in enumerate(coords)}
    num_segments = max(1, len(coords) - 1)

    size = 1
    while size < num_segments:
        size *= 2
    has_any = [False] * (2 * size)
    full = [False] * (2 * size)

    def has_occupied(node: int, nl: int, nr: int, ql: int, qr: int) -> bool:
        if qr <= nl or nr <= ql or not has_any[node]:
            return False
        if full[node] or (ql <= nl and nr <= qr):
            return has_any[node]
        mid = (nl + nr) // 2
        return has_occupied(2 * node, nl, mid, ql, qr) or has_occupied(
            2 * node + 1, mid, nr, ql, qr
        )

    def mark_occupied(node: int, nl: int, nr: int, ql: int, qr: int) -> None:
        if qr <= nl or nr <= ql or full[node]:
            return
        if ql <= nl and nr <= qr:
            full[node] = True
            has_any[node] = True
            return
        mid = (nl + nr) // 2
        mark_occupied(2 * node, nl, mid, ql, qr)
        mark_occupied(2 * node + 1, mid, nr, ql, qr)
        has_any[node] = has_any[2 * node] or has_any[2 * node + 1]
        full[node] = full[2 * node] and full[2 * node + 1]

    ordered = sorted(span_list, key=lambda s: (-s.priority, -s.length, s.start))
    accepted: list[Span] = []

    for candidate in ordered:
        left = coord_idx[candidate.start]
        right = coord_idx[candidate.end]
        if left >= right:
            continue
        if has_occupied(1, 0, size, left, right):
            continue
        accepted.append(candidate)
        mark_occupied(1, 0, size, left, right)

    accepted.sort(key=lambda s: s.start)
    return accepted


def _mask_value(entity_type: EntityType, raw: str) -> str:
    """Produce a minimally revealing masked string preserving no sensitive prefixes."""
    if entity_type == EntityType.EMAIL:
        local, _ = raw.split("@", 1)
        first = local[0] if local else "*"
        return f"{first}***@***"

    if entity_type == EntityType.PLATE:
        return "* **** **"

    if entity_type in (EntityType.PERSON, EntityType.ADDRESS):
        return f"[{entity_type.value}_MASKED]"

    if len(raw) <= 4:
        return "*" * len(raw)
    return f"{'*' * (len(raw) - 2)}{raw[-2:]}"


class Redactor:
    """Detects and redacts Indonesian PII entities from unstructured text."""

    def __init__(
        self,
        enabled_entities: Iterable[EntityType] | None = None,
        hmac_key: bytes | str | None = None,
    ) -> None:
        if enabled_entities is None:
            self.enabled_entities = set(EntityType)
        else:
            if isinstance(enabled_entities, str | bytes):
                raise TypeError(
                    "enabled_entities must be an iterable of EntityType, not str/bytes."
                )
            parsed: set[EntityType] = set()
            for item in enabled_entities:
                if not isinstance(item, EntityType):
                    raise TypeError(
                        f"enabled_entities items must be EntityType, got {type(item).__name__}"
                    )
                parsed.add(item)
            self.enabled_entities = parsed

        if hmac_key is None:
            self._hmac_key: bytes | None = None
        elif isinstance(hmac_key, str):
            key_bytes = hmac_key.encode()
            if len(key_bytes) < 16:
                raise ValueError("hmac_key must be at least 16 bytes (128 bits).")
            self._hmac_key = key_bytes
        elif isinstance(hmac_key, bytes):
            if len(hmac_key) < 16:
                raise ValueError("hmac_key must be at least 16 bytes (128 bits).")
            self._hmac_key = hmac_key
        else:
            raise TypeError("hmac_key must be bytes, str, or None.")

    @staticmethod
    def generate_ephemeral_key() -> bytes:
        """Generate a cryptographically random 256-bit key for single-session hashing."""
        return secrets.token_bytes(32)

    def _add_span(
        self,
        candidates: list[Span],
        orig_text: str,
        index_map: list[int],
        clean_start: int,
        clean_end: int,
        entity_type: EntityType,
        priority: int,
    ) -> None:
        orig_start = index_map[clean_start]
        orig_end = index_map[clean_end - 1] + 1
        candidates.append(
            Span(
                start=orig_start,
                end=orig_end,
                entity_type=entity_type,
                text=orig_text[orig_start:orig_end],
                priority=priority,
            )
        )

    def detect(self, text: str) -> list[Span]:
        """Return resolved non-overlapping PII spans found in `text`."""
        if not isinstance(text, str):
            raise TypeError(f"text must be str, got {type(text).__name__}")
        if not text:
            return []

        cleaned, index_map = strip_zero_width_with_map(text)
        if not cleaned:
            return []

        candidates: list[Span] = []

        self._detect_identifiers(cleaned, text, index_map, candidates)
        self._detect_contact_and_plates(cleaned, text, index_map, candidates)
        self._detect_labeled_entities(cleaned, text, index_map, candidates)

        return resolve_overlaps(candidates)

    def _detect_identifiers(
        self,
        cleaned: str,
        orig_text: str,
        index_map: list[int],
        candidates: list[Span],
    ) -> None:
        if EntityType.NIK in self.enabled_entities:
            for pattern, allow_sep in ((_NIK_CONTIGUOUS_RE, False), (_NIK_SEP_RE, True)):
                for m in pattern.finditer(cleaned):
                    if is_valid_nik(m.group(), allow_separators=allow_sep):
                        ctx = has_context_keyword(
                            cleaned, m.start(), m.end(), _NIK_CONTEXT, same_clause=True
                        )
                        prio = 115 if ctx else 100
                        self._add_span(
                            candidates, orig_text, index_map,
                            m.start(), m.end(), EntityType.NIK, prio,
                        )
            for m in _NIK_17_RE.finditer(cleaned):
                if has_context_keyword(
                    cleaned, m.start(), m.end(), _NIK_CONTEXT, same_clause=True
                ):
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.NIK, 110,
                    )

        if EntityType.KK in self.enabled_entities:
            for pattern in (_NIK_CONTIGUOUS_RE, _NIK_17_RE):
                for m in pattern.finditer(cleaned):
                    if has_context_keyword(
                        cleaned, m.start(), m.end(), _KK_CONTEXT, same_clause=True
                    ):
                        self._add_span(
                            candidates, orig_text, index_map,
                            m.start(), m.end(), EntityType.KK, 120,
                        )

        if EntityType.NPWP in self.enabled_entities:
            for m in _NPWP_FORMATTED_RE.finditer(cleaned):
                if is_valid_npwp(m.group()):
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.NPWP, 105,
                    )
            for m in _NPWP_RAW_RE.finditer(cleaned):
                if has_context_keyword(
                    cleaned, m.start(), m.end(), _NPWP_CONTEXT, same_clause=True
                ):
                    if is_valid_npwp(m.group()):
                        self._add_span(
                            candidates, orig_text, index_map,
                            m.start(), m.end(), EntityType.NPWP, 120,
                        )

        if EntityType.BANK_CARD in self.enabled_entities:
            for m in _BANK_CARD_RE.finditer(cleaned):
                ctx = has_context_keyword(
                    cleaned, m.start(), m.end(), _CARD_CONTEXT, same_clause=True
                )
                if is_valid_luhn(m.group(), require_iin=not ctx):
                    prio = 120 if ctx else 95
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.BANK_CARD, prio,
                    )

        if EntityType.BANK_ACCOUNT in self.enabled_entities:
            for m in _BANK_ACCOUNT_RE.finditer(cleaned):
                num_digits = len(digits_only(m.group()))
                if 9 <= num_digits <= 16:
                    if has_context_keyword(
                        cleaned, m.start(), m.end(), _BANK_ACCT_CONTEXT, same_clause=True
                    ):
                        self._add_span(
                            candidates, orig_text, index_map,
                            m.start(), m.end(), EntityType.BANK_ACCOUNT, 110,
                        )

        if EntityType.BPJS in self.enabled_entities:
            for m in _BPJS_RE.finditer(cleaned):
                if has_context_keyword(
                    cleaned, m.start(), m.end(), _BPJS_CONTEXT, same_clause=True
                ):
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.BPJS, 115,
                    )

        if EntityType.SIM in self.enabled_entities:
            for m in _SIM_RE.finditer(cleaned):
                num_digits = len(digits_only(m.group()))
                if 12 <= num_digits <= 14:
                    if has_context_keyword(
                        cleaned, m.start(), m.end(), _SIM_CONTEXT, same_clause=True
                    ):
                        self._add_span(
                            candidates, orig_text, index_map,
                            m.start(), m.end(), EntityType.SIM, 112,
                        )

        if EntityType.PASSPORT in self.enabled_entities:
            for m in _PASSPORT_RE.finditer(cleaned):
                if has_context_keyword(
                    cleaned, m.start(), m.end(), _PASSPORT_CONTEXT, same_clause=True
                ):
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.PASSPORT, 112,
                    )

    def _detect_contact_and_plates(
        self,
        cleaned: str,
        orig_text: str,
        index_map: list[int],
        candidates: list[Span],
    ) -> None:
        if EntityType.EMAIL in self.enabled_entities:
            for m in _EMAIL_RE.finditer(cleaned):
                if is_valid_email(m.group()):
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.EMAIL, 100,
                    )

        if EntityType.PHONE in self.enabled_entities:
            for pattern in (_PHONE_MOBILE_RE, _PHONE_LANDLINE_RE):
                for m in pattern.finditer(cleaned):
                    if is_valid_phone(m.group()):
                        self._add_span(
                            candidates, orig_text, index_map,
                            m.start(), m.end(), EntityType.PHONE, 90,
                        )

        if EntityType.PLATE in self.enabled_entities:
            for m in _PLATE_RE.finditer(cleaned):
                prefix, num_part, suffix = m.group(1), m.group(2), m.group(3) or ""
                ctx = has_context_keyword(
                    cleaned, m.start(), m.end(), _PLATE_CONTEXT,
                    same_clause=True, split_commas=True,
                )
                # Without spaces/dots, require uppercase or explicit plate context.
                has_sep = (" " in m.group()) or ("." in m.group())
                if not has_sep and not (m.group().isupper() or ctx):
                    continue
                if not has_sep and not suffix:
                    continue
                if is_valid_plate(prefix, num_part, suffix, has_context=ctx):
                    prio = 85 if ctx else 75
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(), m.end(), EntityType.PLATE, prio,
                    )

    def _detect_labeled_entities(
        self,
        cleaned: str,
        orig_text: str,
        index_map: list[int],
        candidates: list[Span],
    ) -> None:
        if EntityType.PERSON in self.enabled_entities:
            for pattern, prio in ((_PERSON_COLON_RE, 82), (_PERSON_CAP_RE, 80)):
                for m in pattern.finditer(cleaned):
                    self._add_span(
                        candidates, orig_text, index_map,
                        m.start(1), m.end(1), EntityType.PERSON, prio,
                    )

        if EntityType.ADDRESS in self.enabled_entities:
            for m in _ADDRESS_PREFIX_RE.finditer(cleaned):
                self._add_span(
                    candidates, orig_text, index_map,
                    m.start(), m.end(), EntityType.ADDRESS, 82,
                )
            for m in _ADDRESS_LABELED_RE.finditer(cleaned):
                self._add_span(
                    candidates, orig_text, index_map,
                    m.start(1), m.end(1), EntityType.ADDRESS, 78,
                )

    def _format_replacement(
        self,
        span: Span,
        mode: RedactionMode,
        counters: dict[str, int],
        canonical_to_placeholder: dict[tuple[EntityType, str], str],
    ) -> str:
        canonical = canonicalize_entity(span.entity_type, span.text)

        if mode == RedactionMode.PLACEHOLDER:
            key = (span.entity_type, canonical)
            if key not in canonical_to_placeholder:
                etype = span.entity_type.value
                idx = counters.get(etype, 0) + 1
                counters[etype] = idx
                canonical_to_placeholder[key] = f"<{etype}_{idx}>"
            return canonical_to_placeholder[key]

        if mode == RedactionMode.MASK:
            return _mask_value(span.entity_type, span.text)

        if mode == RedactionMode.HASH:
            assert self._hmac_key is not None
            payload = f"{span.entity_type.value}:{canonical}".encode()
            digest = hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()[:32]
            return f"<{span.entity_type.value}:{digest}>"

        if mode == RedactionMode.TAG:
            return f"[{span.entity_type.value}]"

        raise ValueError(f"Unsupported RedactionMode: {mode!r}")

    def redact(
        self,
        text: str,
        mode: RedactionMode = RedactionMode.PLACEHOLDER,
        *,
        shared_counters: dict[str, int] | None = None,
        shared_canonical_map: dict[tuple[EntityType, str], str] | None = None,
    ) -> RedactionResult:
        """Detect and replace PII in `text` using `mode`."""
        if not isinstance(text, str):
            raise TypeError(f"text must be str, got {type(text).__name__}")
        if not isinstance(mode, RedactionMode):
            raise ValueError(
                f"Invalid RedactionMode: {mode!r}. Expected an instance of RedactionMode."
            )
        if mode == RedactionMode.HASH and self._hmac_key is None:
            raise ValueError(
                "RedactionMode.HASH requires an explicit non-empty hmac_key. "
                "Pass hmac_key=... to Redactor() or use Redactor.generate_ephemeral_key()."
            )

        spans = self.detect(text)
        if not spans:
            return RedactionResult(text=text)

        counters = shared_counters if shared_counters is not None else {}
        canonical_map = shared_canonical_map if shared_canonical_map is not None else {}

        # Avoid colliding with literal <ENTITY_k> tokens (any case) in raw text.
        for existing in _EXISTING_PLACEHOLDER_RE.finditer(text):
            etype_name = existing.group(1).upper()
            num_val = int(existing.group(2))
            if num_val > counters.get(etype_name, 0):
                counters[etype_name] = num_val

        reverse_mapping: dict[str, str] = {}
        final_spans: list[Span] = []

        chunks: list[str] = []
        cursor = 0
        for span in spans:
            chunks.append(text[cursor : span.start])
            replacement = self._format_replacement(span, mode, counters, canonical_map)
            chunks.append(replacement)
            if mode == RedactionMode.PLACEHOLDER and replacement not in reverse_mapping:
                reverse_mapping[replacement] = span.text
            final_spans.append(
                Span(
                    start=span.start,
                    end=span.end,
                    entity_type=span.entity_type,
                    text=span.text,
                    replacement=replacement,
                    priority=span.priority,
                )
            )
            cursor = span.end
        chunks.append(text[cursor:])

        return RedactionResult(
            text="".join(chunks),
            spans=final_spans,
            mapping=reverse_mapping,
        )

    @staticmethod
    def restore(text: str, mapping: dict[str, str]) -> str:
        """Restore placeholder tokens back to original PII values (case-insensitive)."""
        if not isinstance(text, str):
            raise TypeError(f"text must be str, got {type(text).__name__}")
        if not isinstance(mapping, dict):
            raise TypeError(f"mapping must be dict, got {type(mapping).__name__}")
        if not mapping:
            return text

        normalized_map: dict[str, str] = {}
        for key, value in mapping.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise TypeError("mapping keys and values must all be str.")
            normalized_map[key.lower()] = value

        sorted_keys = sorted(mapping.keys(), key=len, reverse=True)
        pattern = re.compile(
            "|".join(re.escape(k) for k in sorted_keys),
            re.IGNORECASE,
        )
        return pattern.sub(lambda m: normalized_map[m.group(0).lower()], text)
