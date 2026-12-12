"""Unified pipeline combining PII redaction and Indonesian text normalization."""

from __future__ import annotations

from .normalizer import IndonesianNormalizer
from .redactor import Redactor
from .types import RedactionMode, SanitizeResult


class Sanitizer:
    """High-level facade for sanitizing Indonesian text before analytics or LLM calls."""

    def __init__(
        self,
        redactor: Redactor | None = None,
        normalizer: IndonesianNormalizer | None = None,
    ) -> None:
        self.redactor = redactor or Redactor()
        self.normalizer = normalizer or IndonesianNormalizer()

    def sanitize(
        self,
        text: str,
        redact: bool = True,
        normalize: bool = True,
        mode: RedactionMode = RedactionMode.PLACEHOLDER,
    ) -> SanitizeResult:
        """Redact PII first (preserving context), then normalize surrounding Indonesian text."""
        current_text = text
        spans = []
        mapping: dict[str, str] = {}

        if redact:
            redaction = self.redactor.redact(current_text, mode=mode)
            current_text = redaction.text
            spans = redaction.spans
            mapping = redaction.mapping

        if normalize:
            current_text = self.normalizer.normalize(current_text)

        return SanitizeResult(
            text=current_text,
            original_text=text,
            spans=spans,
            mapping=mapping,
            normalized=normalize,
            redacted=redact,
        )

    @staticmethod
    def restore(text: str, mapping: dict[str, str]) -> str:
        """Restore placeholder tokens using a previously returned mapping."""
        return Redactor.restore(text, mapping)
