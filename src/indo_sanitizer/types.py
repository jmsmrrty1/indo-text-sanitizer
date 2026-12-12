"""Shared data structures and enums for indo-text-sanitizer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class EntityType(str, Enum):
    """Supported Indonesian PII entity categories."""

    NIK = "NIK"
    NPWP = "NPWP"
    PHONE = "PHONE"
    EMAIL = "EMAIL"
    BANK_CARD = "BANK_CARD"
    PLATE = "PLATE"


class RedactionMode(str, Enum):
    """Strategies for replacing detected PII spans."""

    PLACEHOLDER = "placeholder"  # e.g. <NIK_1>, reversible via mapping
    MASK = "mask"                # e.g. 3273********0001
    HASH = "hash"                # e.g. <NIK:a1b2c3d4>
    TAG = "tag"                  # e.g. [NIK]


@dataclass(frozen=True)
class Span:
    """A detected PII span in the original text."""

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


@dataclass
class SanitizeResult:
    """Combined output from redaction and text normalization."""

    text: str
    original_text: str
    spans: list[Span] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)
    normalized: bool = False
    redacted: bool = False
