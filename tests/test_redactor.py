"""Unit tests for line-buffered secret redaction (chunks, URL-encoding, short threshold)."""

from __future__ import annotations

from app.core.constants import REDACTED_PLACEHOLDER
from app.core.redactor import LineBufferedRedactor, SecretRedactor


def test_secret_split_across_chunks_is_redacted() -> None:
    emitted: list[str] = []
    redactor = SecretRedactor(["my-super-secret-token"])
    buf = LineBufferedRedactor(redactor, emitted.append)

    # Split secret across three separate TCP/SSH chunks.
    assert buf.feed("Connecting with token=my-sup") == []
    assert buf.feed("er-secret-") == []
    completed = buf.feed("token ok\n")

    assert completed == [f"Connecting with token={REDACTED_PLACEHOLDER} ok"]
    assert emitted == completed
    assert "my-super-secret-token" not in completed[0]


def test_url_encoded_secret_is_redacted() -> None:
    secret = "p@ss/word+123="
    redactor = SecretRedactor([secret])
    url = "postgres://user:p%40ss%2Fword%2B123%3D@localhost/db"
    result = redactor.redact(url)
    assert "p%40ss" not in result
    assert REDACTED_PLACEHOLDER in result


def test_short_secret_below_min_length_is_ignored() -> None:
    redactor = SecretRedactor(["ab"], min_length=4)
    assert redactor.redact("about absolute path") == "about absolute path"


def test_flush_redacts_trailing_partial_line() -> None:
    redactor = SecretRedactor(["secret-eof-val"])
    buf = LineBufferedRedactor(redactor)
    assert buf.feed("tail=secret-eof-val") == []
    flushed = buf.flush()
    assert flushed == [f"tail={REDACTED_PLACEHOLDER}"]
    assert buf.flush() == []
