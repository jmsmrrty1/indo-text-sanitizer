"""Unified pipeline combining PII redaction and Indonesian text normalization."""

from __future__ import annotations

from .normalizer import IndonesianNormalizer
from .redactor import Redactor
from .types import EntityType, RedactionMode, SanitizeResult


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
        *,
        include_original: bool = False,
        shared_counters: dict[str, int] | None = None,
        shared_canonical_map: dict[tuple[EntityType, str], str] | None = None,
    ) -> SanitizeResult:
        """Redact PII first (preserving context), then normalize surrounding Indonesian text."""
        if not isinstance(text, str):
            raise TypeError(f"text must be str, got {type(text).__name__}")
        if not isinstance(mode, RedactionMode):
            raise ValueError(
                f"Invalid RedactionMode: {mode!r}. Expected an instance of RedactionMode."
            )

        current_text = text
        spans = []
        mapping: dict[str, str] = {}

        if redact:
            redaction = self.redactor.redact(
                current_text,
                mode=mode,
                shared_counters=shared_counters,
                shared_canonical_map=shared_canonical_map,
            )
            current_text = redaction.text
            spans = redaction.spans
            mapping = redaction.mapping

        if normalize:
            current_text = self.normalizer.normalize(current_text)

        return SanitizeResult(
            text=current_text,
            original_text=text if include_original else None,
            spans=spans,
            mapping=mapping,
            normalized=normalize,
            redacted=redact,
        )

    @staticmethod
    def restore(text: str, mapping: dict[str, str]) -> str:
        """Restore placeholder tokens using a previously returned mapping."""
        return Redactor.restore(text, mapping)
