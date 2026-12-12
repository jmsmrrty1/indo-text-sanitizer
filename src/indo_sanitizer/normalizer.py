"""Placeholder-aware Indonesian informal text and slang normalizer."""

from __future__ import annotations

import json
import re
from importlib import resources

# Matches placeholder, hash, or tag tokens emitted by Redactor so they remain intact.
_PROTECTED_TOKEN_RE = re.compile(
    r"(<[A-Z_]+_\d+>|<[A-Z_]+:[a-f0-9]+>|\[[A-Z_]+(?:_MASKED)?\])"
)
_WORD_WITH_PUNCT_RE = re.compile(r"^([^\w]*?)([A-Za-z0-9-]+)([^\w]*)$")
_REPEATED_CHAR_RE = re.compile(r"([a-zA-Z])\1{2,}")
_NUMBER_REDUPLICATION_RE = re.compile(r"^([a-zA-Z]{3,})2([a-zA-Z]*)$")
_HYPHEN_CLITIC_RE = re.compile(r"^([A-Za-z]+)-(nya|ku|mu|kah|lah|pun)$", re.IGNORECASE)
_WHITESPACE_SPLIT_RE = re.compile(r"(\s+)")

# Valid Indonesian words containing double vowels that should collapse 3+ chars to 2.
_DOUBLE_LETTER_WORDS = frozenset({"maaf", "saat", "taat"})

# Optional pronoun register normalization (disabled by default to preserve tone).
_PRONOUN_SLANG = {
    "gue": "saya",
    "gw": "saya",
    "lu": "kamu",
    "lo": "kamu",
}


def load_default_slang() -> dict[str, str]:
    """Load the bundled Indonesian slang normalization dictionary."""
    data_file = resources.files("indo_sanitizer.data").joinpath("slang_id.json")
    with data_file.open("r", encoding="utf-8") as fh:
        raw: dict[str, str] = json.load(fh)
    return {k.lower(): v for k, v in raw.items()}


def _collapse_elongation(word: str) -> str:
    """Reduce expressive character elongation while preserving original letter case."""
    if not _REPEATED_CHAR_RE.search(word):
        return word

    collapsed_double = _REPEATED_CHAR_RE.sub(r"\1\1", word)
    if collapsed_double.lower() in _DOUBLE_LETTER_WORDS:
        return collapsed_double

    return _REPEATED_CHAR_RE.sub(r"\1", word)


def _match_case(source: str, replacement: str) -> str:
    if not replacement:
        return replacement
    if len(source) > 1 and source.isupper():
        return replacement.upper()
    if source.istitle():
        return replacement[0].upper() + replacement[1:]
    return replacement


class IndonesianNormalizer:
    """Normalizes informal Indonesian chat/text while preserving PII placeholders."""

    def __init__(
        self,
        extra_slang: dict[str, str] | None = None,
        collapse_repeated_chars: bool = True,
        expand_reduplication: bool = True,
        normalize_pronouns: bool = False,
    ) -> None:
        self.slang_map = load_default_slang()
        if normalize_pronouns:
            self.slang_map.update(_PRONOUN_SLANG)
        if extra_slang:
            for key, value in extra_slang.items():
                self.slang_map[key.lower()] = value
        self.collapse_repeated_chars = collapse_repeated_chars
        self.expand_reduplication = expand_reduplication

    def _normalize_core(self, core: str) -> str:
        # Handle hyphenated clitics such as "yg-nya" -> "yang-nya".
        clitic_match = _HYPHEN_CLITIC_RE.match(core)
        if clitic_match:
            stem, clitic = clitic_match.groups()
            norm_stem = self._normalize_core(stem)
            return f"{norm_stem}-{clitic}"

        if "-" in core:
            return core

        normalized = core
        if self.collapse_repeated_chars:
            normalized = _collapse_elongation(normalized)

        if self.expand_reduplication:
            redup = _NUMBER_REDUPLICATION_RE.match(normalized)
            if redup:
                stem, tail = redup.groups()
                stem_norm = self.slang_map.get(stem.lower(), stem)
                stem_out = _match_case(stem, stem_norm)
                second = stem_norm.upper() if (len(stem) > 1 and stem.isupper()) else stem_norm
                return f"{stem_out}-{second.lower() if not stem.isupper() else second}{tail}"

        mapped = self.slang_map.get(normalized.lower())
        if mapped is not None:
            normalized = _match_case(core, mapped)

        return normalized

    def _normalize_token(self, token: str) -> str:
        match = _WORD_WITH_PUNCT_RE.match(token)
        if not match:
            return token
        prefix, core, suffix = match.groups()
        return f"{prefix}{self._normalize_core(core)}{suffix}"

    def _normalize_segment(self, segment: str) -> str:
        chunks = _WHITESPACE_SPLIT_RE.split(segment)
        out: list[str] = []
        for idx, chunk in enumerate(chunks):
            if not chunk:
                continue
            # Odd indices from capturing split are exact whitespace runs; preserve verbatim.
            if idx % 2 == 1:
                out.append(chunk)
            else:
                out.append(self._normalize_token(chunk))
        return "".join(out)

    def normalize(self, text: str) -> str:
        """Normalize Indonesian slang and typos without altering PII placeholders."""
        if not isinstance(text, str):
            raise TypeError(f"text must be str, got {type(text).__name__}")
        if not text:
            return text

        parts = _PROTECTED_TOKEN_RE.split(text)
        result: list[str] = []
        for idx, part in enumerate(parts):
            if not part:
                continue
            if idx % 2 == 1:
                result.append(part)
            else:
                result.append(self._normalize_segment(part))
        return "".join(result)
