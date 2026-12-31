"""Line-buffered secret redaction so secrets split across SSH chunks never leak."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from urllib.parse import quote

from app.core.constants import MIN_SECRET_MASK_LENGTH, REDACTED_PLACEHOLDER


class SecretRedactor:
    """Masks raw and URL-encoded secret values in text."""

    def __init__(
        self,
        secrets: Iterable[str] | None = None,
        min_length: int = MIN_SECRET_MASK_LENGTH,
        placeholder: str = REDACTED_PLACEHOLDER,
    ) -> None:
        self._min_length = min_length
        self._placeholder = placeholder
        self._variants: list[str] = []
        self._seen: set[str] = set()
        if secrets:
            self.add_many(secrets)

    def add(self, secret: str | None) -> None:
        """Register a secret and its URL-encoded representations."""
        if not secret:
            return
        candidates = {
            secret,
            quote(secret, safe=""),
            quote(secret, safe="/:@"),
        }
        changed = False
        for candidate in candidates:
            if len(candidate) >= self._min_length and candidate not in self._seen:
                self._seen.add(candidate)
                self._variants.append(candidate)
                changed = True
        if changed:
            # Replace longer variants first to prevent partial unmasked leftovers.
            self._variants.sort(key=len, reverse=True)

    def add_many(self, secrets: Iterable[str]) -> None:
        """Register multiple secret values."""
        for item in secrets:
            self.add(item)

    def redact(self, text: str) -> str:
        """Return text with all registered secrets masked."""
        if not text or not self._variants:
            return text
        output = text
        for variant in self._variants:
            if variant in output:
                output = output.replace(variant, self._placeholder)
        return output


class LineBufferedRedactor:
    """Buffers arbitrary stream chunks until newline boundaries before redacting."""

    def __init__(
        self,
        redactor: SecretRedactor,
        emit_line: Callable[[str], None] | None = None,
    ) -> None:
        self._redactor = redactor
        self._emit_line = emit_line
        self._buffer = ""

    def feed(self, chunk: str) -> list[str]:
        """Accept a raw stream chunk and return fully completed, redacted lines."""
        if not chunk:
            return []
        normalized = chunk.replace("\r\n", "\n").replace("\r", "\n")
        self._buffer += normalized
        completed: list[str] = []
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            safe_line = self._redactor.redact(line)
            completed.append(safe_line)
            if self._emit_line is not None:
                self._emit_line(safe_line)
        return completed

    def flush(self) -> list[str]:
        """Flush and redact any trailing partial line at EOF."""
        if not self._buffer:
            return []
        safe_line = self._redactor.redact(self._buffer)
        self._buffer = ""
        if self._emit_line is not None:
            self._emit_line(safe_line)
        return [safe_line]
