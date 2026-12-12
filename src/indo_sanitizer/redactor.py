"""Indonesian PII redactor with overlap resolution and reversible placeholders."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

from .types import EntityType, RedactionMode, RedactionResult, Span
from .validators import digits_only, has_context_keyword, is_valid_luhn, is_valid_nik

_NIK_RE = re.compile(r"(?<!\d)\d{16}(?!\d)")
_NPWP_FORMATTED_RE = re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\d)")
_NPWP_RAW_RE = re.compile(r"(?<!\d)\d{15}(?!\d)")
_BANK_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_MOBILE_RE = re.compile(
    r"(?<!\d)(?:\+62|62|0)[\s.-]?8\d{1,3}(?:[\s.-]?\d{3,4}){1,3}(?!\d)"
)
_PHONE_LANDLINE_RE = re.compile(
    r"(?<!\d)(?:\(\s*0\d{2,3}\s*\)|(?:\+62|0)[\s.-]?(?:21|22|24|31|61))[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)"
)
_PLATE_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{1,2}\s+\d{1,4}\s+[A-Z]{1,3}(?![A-Za-z0-9])")

_NIK_CONTEXT = ("nik", "ktp", "ektp", "e-ktp", "identitas", "kk")
_NPWP_CONTEXT = ("npwp", "pajak")
_CARD_CONTEXT = ("kartu", "card", "visa", "mastercard", "debit", "kredit", "cc")


def resolve_overlaps(spans: Iterable[Span]) -> list[Span]:
    """Select a non-overlapping set of spans, favoring higher priority then longer match."""
    ordered = sorted(spans, key=lambda s: (-s.priority, -s.length, s.start))
    accepted: list[Span] = []
    for candidate in ordered:
        if any(candidate.overlaps(existing) for existing in accepted):
            continue
        accepted.append(candidate)
    accepted.sort(key=lambda s: s.start)
    return accepted


def _mask_value(entity_type: EntityType, raw: str) -> str:
    """Produce a partially masked representation preserving structural edges."""
    if entity_type == EntityType.EMAIL:
        local, domain = raw.split("@", 1)
        visible = local[0] if local else "*"
        return f"{visible}***@{domain}"

    if entity_type in (EntityType.NIK, EntityType.BANK_CARD, EntityType.NPWP):
        if len(raw) <= 6:
            return "*" * len(raw)
        return f"{raw[:4]}{'*' * (len(raw) - 8)}{raw[-4:]}"

    if entity_type == EntityType.PHONE:
        if len(raw) <= 6:
            return "*" * len(raw)
        return f"{raw[:4]}{'*' * (len(raw) - 6)}{raw[-2:]}"

    if entity_type == EntityType.PLATE:
        parts = raw.split()
        if len(parts) == 3:
            return f"{parts[0]} {'*' * len(parts[1])} {parts[2]}"
    return "*" * len(raw)


class Redactor:
    """Detects and redacts Indonesian PII entities from unstructured text."""

    def __init__(
        self,
        enabled_entities: Iterable[EntityType] | None = None,
        hash_salt: str = "",
    ) -> None:
        self.enabled_entities = (
            set(enabled_entities) if enabled_entities is not None else set(EntityType)
        )
        self.hash_salt = hash_salt

    def detect(self, text: str) -> list[Span]:
        """Return resolved non-overlapping PII spans found in `text`."""
        candidates: list[Span] = []

        if EntityType.NIK in self.enabled_entities:
            for m in _NIK_RE.finditer(text):
                if is_valid_nik(m.group()):
                    prio = 110 if has_context_keyword(text, m.start(), _NIK_CONTEXT) else 100
                    candidates.append(
                        Span(m.start(), m.end(), EntityType.NIK, m.group(), priority=prio)
                    )

        if EntityType.NPWP in self.enabled_entities:
            for m in _NPWP_FORMATTED_RE.finditer(text):
                candidates.append(
                    Span(m.start(), m.end(), EntityType.NPWP, m.group(), priority=95)
                )
            for m in _NPWP_RAW_RE.finditer(text):
                if has_context_keyword(text, m.start(), _NPWP_CONTEXT):
                    candidates.append(
                        Span(m.start(), m.end(), EntityType.NPWP, m.group(), priority=90)
                    )

        if EntityType.BANK_CARD in self.enabled_entities:
            for m in _BANK_CARD_RE.finditer(text):
                if is_valid_luhn(m.group()):
                    prio = 95 if has_context_keyword(text, m.start(), _CARD_CONTEXT) else 85
                    candidates.append(
                        Span(m.start(), m.end(), EntityType.BANK_CARD, m.group(), priority=prio)
                    )

        if EntityType.EMAIL in self.enabled_entities:
            for m in _EMAIL_RE.finditer(text):
                candidates.append(
                    Span(m.start(), m.end(), EntityType.EMAIL, m.group(), priority=90)
                )

        if EntityType.PHONE in self.enabled_entities:
            for pattern in (_PHONE_MOBILE_RE, _PHONE_LANDLINE_RE):
                for m in pattern.finditer(text):
                    num_digits = len(digits_only(m.group()))
                    if 9 <= num_digits <= 15:
                        candidates.append(
                            Span(m.start(), m.end(), EntityType.PHONE, m.group(), priority=80)
                        )

        if EntityType.PLATE in self.enabled_entities:
            for m in _PLATE_RE.finditer(text):
                candidates.append(
                    Span(m.start(), m.end(), EntityType.PLATE, m.group(), priority=70)
                )

        return resolve_overlaps(candidates)

    def _format_replacement(
        self,
        span: Span,
        mode: RedactionMode,
        counters: dict[EntityType, int],
        value_to_placeholder: dict[tuple[EntityType, str], str],
    ) -> str:
        if mode == RedactionMode.PLACEHOLDER:
            key = (span.entity_type, span.text)
            if key not in value_to_placeholder:
                idx = counters.get(span.entity_type, 0) + 1
                counters[span.entity_type] = idx
                value_to_placeholder[key] = f"<{span.entity_type.value}_{idx}>"
            return value_to_placeholder[key]

        if mode == RedactionMode.MASK:
            return _mask_value(span.entity_type, span.text)

        if mode == RedactionMode.HASH:
            digest = hashlib.sha256(f"{self.hash_salt}{span.text}".encode()).hexdigest()[:8]
            return f"<{span.entity_type.value}:{digest}>"

        return f"[{span.entity_type.value}]"

    def redact(
        self,
        text: str,
        mode: RedactionMode = RedactionMode.PLACEHOLDER,
    ) -> RedactionResult:
        """Detect and replace PII in `text` using `mode`."""
        spans = self.detect(text)
        if not spans:
            return RedactionResult(text=text)

        counters: dict[EntityType, int] = {}
        value_to_placeholder: dict[tuple[EntityType, str], str] = {}
        reverse_mapping: dict[str, str] = {}
        final_spans: list[Span] = []

        chunks: list[str] = []
        cursor = 0
        for span in spans:
            chunks.append(text[cursor : span.start])
            replacement = self._format_replacement(span, mode, counters, value_to_placeholder)
            chunks.append(replacement)
            if mode == RedactionMode.PLACEHOLDER:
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
        """Restore placeholder tokens back to their original PII values."""
        if not mapping:
            return text
        pattern = re.compile("|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)))
        return pattern.sub(lambda m: mapping[m.group(0)], text)
