"""Unit tests for security helpers, validation, and destructive path guards."""

from __future__ import annotations

import pytest

from app.core.security import (
    SecurityValidationError,
    ensure_safe_subpath,
    normalize_private_key,
    parse_env_secrets,
    quote_arg,
    validate_host_header,
    validate_origin_header,
    validate_shared_relpath,
    validate_vps_host,
    validate_vps_path,
    validate_vps_user,
    verify_session_token,
)


def test_session_token_verification() -> None:
    assert verify_session_token("abc123", "abc123") is True
    assert verify_session_token("abc124", "abc123") is False
    assert verify_session_token(None, "abc123") is False
    assert verify_session_token("", "abc123") is False


def test_host_header_guard() -> None:
    assert validate_host_header("127.0.0.1:8765", 8765) is True
    assert validate_host_header("localhost:8765", 8765) is True
    assert validate_host_header("evil.com:8765", 8765) is False
    assert validate_host_header("127.0.0.1:9999", 8765) is False
    assert validate_host_header(None, 8765) is False


def test_origin_header_guard() -> None:
    assert validate_origin_header("http://127.0.0.1:8765", 8765) is True
    assert validate_origin_header("http://localhost:8765", 8765) is True
    assert validate_origin_header("https://evil.example.com", 8765) is False
    assert validate_origin_header("http://127.0.0.1:9999", 8765) is False
    assert validate_origin_header(None, 8765) is False


@pytest.mark.parametrize("host", ["203.0.113.10", "example.com", "vps-1.sub.example.com", "::1"])
def test_valid_vps_host(host: str) -> None:
    assert validate_vps_host(host) == host


@pytest.mark.parametrize("host", ["", "bad host", "http://example.com", "a;rm -rf /"])
def test_invalid_vps_host(host: str) -> None:
    with pytest.raises(SecurityValidationError):
        validate_vps_host(host)


def test_vps_user_validation() -> None:
    assert validate_vps_user("ubuntu") == "ubuntu"
    assert validate_vps_user("deploy_user-1") == "deploy_user-1"
    with pytest.raises(SecurityValidationError):
        validate_vps_user("root;whoami")


@pytest.mark.parametrize("bad_path", ["/", "/var", "/var/www", "/etc", "/home", "relative/path", "/var/www/../etc"])
def test_vps_path_rejects_dangerous_paths(bad_path: str) -> None:
    with pytest.raises(SecurityValidationError):
        validate_vps_path(bad_path)


def test_ensure_safe_subpath() -> None:
    assert ensure_safe_subpath("/var/www/myapp", "/var/www/myapp/releases/20260101") == "/var/www/myapp/releases/20260101"
    with pytest.raises(SecurityValidationError):
        ensure_safe_subpath("/var/www/myapp", "/var/www/myapp")
    with pytest.raises(SecurityValidationError):
        ensure_safe_subpath("/var/www/myapp", "/var/www/other-app/releases/1")
    with pytest.raises(SecurityValidationError):
        ensure_safe_subpath("/var/www/myapp", "/var/www/myapp/../../etc")


def test_shared_relpath_validation() -> None:
    assert validate_shared_relpath(".env") == ".env"
    assert validate_shared_relpath("storage/uploads") == "storage/uploads"
    with pytest.raises(SecurityValidationError):
        validate_shared_relpath("../secret")


def test_quote_arg_escapes_shell_metacharacters() -> None:
    quoted = quote_arg("hello; rm -rf /")
    assert quoted.startswith("'") and quoted.endswith("'")


def test_normalize_private_key_converts_crlf() -> None:
    raw = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nAAAABBBB\r\n-----END OPENSSH PRIVATE KEY-----\r\n"
    normalized = normalize_private_key(raw)
    assert "\r" not in normalized
    assert normalized.endswith("\n")


def test_parse_env_secrets() -> None:
    content = """
    # comment
    API_KEY="super-secret-value"
    DB_PASS='p@ss/word:123'
    EMPTY=
    """
    extracted = parse_env_secrets(content)
    assert "super-secret-value" in extracted
    assert "p@ss/word:123" in extracted
