"""Placeholder-aware Indonesian informal text and slang normalizer."""

from __future__ import annotations

import json
import re
from importlib import resources

# Matches placeholder, hash, or tag tokens emitted by Redactor so they remain intact.
_PROTECTED_TOKEN_RE = re.compile(r"(<[A-Z_]+_\d+>|<[A-Z_]+:[a-f0-9]+>|\[[A-Z_]+\])")
_WORD_WITH_PUNCT_RE = re.compile(r"^([^\w]*?)([A-Za-z0-9]+)([^\w]*)$")
_REPEATED_CHAR_RE = re.compile(r"([a-zA-Z])\1{2,}")
_NUMBER_REDUPLICATION_RE = re.compile(r"^([a-zA-Z]{3,})2([a-zA-Z]*)$")
_WHITESPACE_RE = re.compile(r"[ \t]+")

# Valid Indonesian words containing double vowels that should collapse 3+ chars to 2, not 1.
_DOUBLE_LETTER_WORDS = frozenset({"maaf", "saat", "taat"})


def load_default_slang() -> dict[str, str]:
    """Load the bundled Indonesian slang normalization dictionary."""
    data_file = resources.files("indo_sanitizer.data").joinpath("slang_id.json")
    with data_file.open("r", encoding="utf-8") as fh:
        raw: dict[str, str] = json.load(fh)
    return {k.lower(): v for k, v in raw.items()}


def _collapse_elongation(word: str) -> str:
    """Reduce expressive character elongation (e.g. 'bangeeet' -> 'banget')."""
    if not _REPEATED_CHAR_RE.search(word):
        return word

    lowered = word.lower()
    collapsed_double = _REPEATED_CHAR_RE.sub(r"\1\1", lowered)
    if collapsed_double in _DOUBLE_LETTER_WORDS:
        return collapsed_double

    return _REPEATED_CHAR_RE.sub(r"\1", word)


def _match_leading_case(source: str, replacement: str) -> str:
    if source.istitle() and replacement:
        return replacement[0].upper() + replacement[1:]
    return replacement


class IndonesianNormalizer:
    """Normalizes informal Indonesian chat/text while preserving PII placeholders."""

    def __init__(
        self,
        extra_slang: dict[str, str] | None = None,
        collapse_repeated_chars: bool = True,
        expand_reduplication: bool = True,
    ) -> None:
        self.slang_map = load_default_slang()
        if extra_slang:
            for key, value in extra_slang.items():
                self.slang_map[key.lower()] = value
        self.collapse_repeated_chars = collapse_repeated_chars
        self.expand_reduplication = expand_reduplication

    def _normalize_token(self, token: str) -> str:
        match = _WORD_WITH_PUNCT_RE.match(token)
        if not match:
            return token

        prefix, core, suffix = match.groups()
        normalized = core

        if self.collapse_repeated_chars:
            normalized = _collapse_elongation(normalized)

        if self.expand_reduplication:
            redup = _NUMBER_REDUPLICATION_RE.match(normalized)
            if redup:
                stem, tail = redup.groups()
                stem_norm = self.slang_map.get(stem.lower(), stem)
                # Preserve capitalization of the original stem if title-cased.
                stem_out = _match_leading_case(stem, stem_norm)
                normalized = f"{stem_out}-{stem_norm.lower()}{tail}"
                return f"{prefix}{normalized}{suffix}"

        mapped = self.slang_map.get(normalized.lower())
        if mapped is not None:
            normalized = _match_leading_case(core, mapped)

        return f"{prefix}{normalized}{suffix}"

    def _normalize_segment(self, segment: str) -> str:
        # Process line-by-line to preserve line breaks while collapsing extra spaces.
        lines = segment.splitlines(keepends=True)
        out_lines: list[str] = []
        for line in lines:
            ending = ""
            if line.endswith("\r\n"):
                body, ending = line[:-2], "\r\n"
            elif line.endswith("\n"):
                body, ending = line[:-1], "\n"
            else:
                body = line

            tokens = body.split(" ")
            norm_tokens = [self._normalize_token(tok) if tok else "" for tok in tokens]
            cleaned = _WHITESPACE_RE.sub(" ", " ".join(norm_tokens)).strip()
            out_lines.append(f"{cleaned}{ending}")
        return "".join(out_lines)

    def normalize(self, text: str) -> str:
        """Normalize Indonesian slang and typos without altering PII placeholders."""
        if not text:
            return text

        parts = _PROTECTED_TOKEN_RE.split(text)
        result: list[str] = []
        for idx, part in enumerate(parts):
            if not part:
                continue
            # Odd indices from capturing split are protected PII tokens.
            if idx % 2 == 1:
                result.append(part)
            else:
                # Preserve boundary spaces adjacent to protected tokens.
                leading = " " if part.startswith(" ") else ""
                trailing = " " if part.endswith(" ") and len(part) > 1 else ""
                normalized = self._normalize_segment(part)
                if normalized:
                    result.append(f"{leading}{normalized}{trailing}")
                elif leading:
                    result.append(" ")
        return "".join(result)
