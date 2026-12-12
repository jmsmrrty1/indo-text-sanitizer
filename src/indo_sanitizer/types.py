"""Shared data structures and enums for indo-text-sanitizer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class EntityType(str, Enum):
    """Supported Indonesian PII entity categories."""

    NIK = "NIK"
    KK = "KK"
    NPWP = "NPWP"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    BANK_CARD = "BANK_CARD"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    BPJS = "BPJS"
    PASSPORT = "PASSPORT"
    SIM = "SIM"
    PLATE = "PLATE"
    PERSON = "PERSON"
    ADDRESS = "ADDRESS"


class RedactionMode(str, Enum):
    """Strategies for replacing detected PII spans."""

    PLACEHOLDER = "placeholder"  # e.g. <NIK_1>, reversible via mapping
    MASK = "mask"                # e.g. ************0001
    HASH = "hash"                # e.g. <NIK:32-hex-hmac> (requires explicit HMAC key)
    TAG = "tag"                  # e.g. [NIK]


@dataclass(frozen=True)
class Span:
    """A detected PII span referencing indices in the original unredacted text."""

    start: int
    end: int
    entity_type: EntityType
    text: str
    replacement: str = ""
    priority: int = 0

    @property
    def length(self) -> int:
        return self.end - self.start

    def overlaps(self, other: Span) -> bool:
        return self.start < other.end and other.start < self.end

    def __repr__(self) -> str:
        return (
            f"Span(start={self.start}, end={self.end}, "
            f"entity_type={self.entity_type.value!r}, length={self.length})"
        )


@dataclass
class RedactionResult:
    """Output of PII redaction including reverse mapping for restoration."""

    text: str
    spans: list[Span] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)

    @property
    def entity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for span in self.spans:
            key = span.entity_type.value
            counts[key] = counts.get(key, 0) + 1
        return counts

    def __repr__(self) -> str:
        return (
            f"RedactionResult(spans={len(self.spans)}, "
            f"entity_counts={self.entity_counts!r})"
        )


@dataclass
class SanitizeResult:
    """Combined output from redaction and text normalization.

    Note: `spans` coordinates reference indices in the original input text
    before normalization.
    """

    text: str
    original_text: str | None = None
    spans: list[Span] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)
    normalized: bool = False
    redacted: bool = False

    def __repr__(self) -> str:
        return (
            f"SanitizeResult(redacted={self.redacted}, normalized={self.normalized}, "
            f"spans={len(self.spans)}, mapping_keys={list(self.mapping)!r})"
        )
