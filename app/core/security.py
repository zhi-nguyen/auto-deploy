"""Security helpers: localhost auth guards, input validation, path safety, quoting.

NOTE: shlex.quote() protects parameterized values (paths, filenames, usernames, hosts)
passed into shell commands. User-editable Install/Build/Start commands are intentionally
arbitrary shell commands and must still be reviewed by the user before execution.
"""

from __future__ import annotations

import hmac
import ipaddress
import posixpath
import re
import shlex
from pathlib import PurePosixPath
from urllib.parse import urlparse

from app.core.constants import (
    ALLOWED_LOOPBACK_HOSTS,
    NON_SECRET_ENV_KEYS,
    NON_SECRET_ENV_VALUES,
    SENSITIVE_ENV_KEY_MARKERS,
    is_forbidden_root_path,
)

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_VPS_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SAFE_PATH_CHARS_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+$")
_SAFE_RELPATH_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_SAFE_SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_GIT_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_GIT_SSH_URL_RE = re.compile(r"^(?:git@[A-Za-z0-9.-]+:[A-Za-z0-9._/-]+|ssh://[A-Za-z0-9.@:/_-]+)$")
_RELEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class SecurityValidationError(ValueError):
    """Raised when an input fails security validation."""


def verify_session_token(provided: str | None, expected: str) -> bool:
    """Compare session tokens in constant time."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _extract_host_and_port(netloc: str) -> tuple[str, int | None]:
    raw = netloc.strip().lower()
    if not raw:
        return "", None
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return "", None
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":"):
            port_str = rest[1:]
            return (host, int(port_str)) if port_str.isdigit() else ("", None)
        return host, None
    if ":" in raw:
        host, port_str = raw.rsplit(":", 1)
        if not port_str.isdigit():
            return "", None
        return host, int(port_str)
    return raw, None


def validate_host_header(host_header: str | None, expected_port: int) -> bool:
    """Allow only loopback Host headers matching the configured port (DNS rebinding guard)."""
    if not host_header:
        return False
    host, port = _extract_host_and_port(host_header)
    if host not in ALLOWED_LOOPBACK_HOSTS:
        return False
    return port is None or port == expected_port


def validate_origin_header(origin_header: str | None, expected_port: int) -> bool:
    """Validate Origin header for state-changing HTTP requests and WebSockets (CSWSH guard)."""
    if not origin_header:
        return False
    parsed = urlparse(origin_header)
    if parsed.scheme not in {"http", "https"}:
        return False
    host, port = _extract_host_and_port(parsed.netloc)
    if host not in ALLOWED_LOOPBACK_HOSTS:
        return False
    return port == expected_port


def validate_vps_host(host: str) -> str:
    """Validate VPS host as a valid IPv4/IPv6 address or RFC-compliant hostname."""
    cleaned = host.strip()
    if not cleaned:
        raise SecurityValidationError("VPS_HOST cannot be empty.")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(cleaned):
        raise SecurityValidationError(f"Invalid VPS_HOST format: {cleaned!r}")
    return cleaned


def validate_vps_user(username: str) -> str:
    """Validate Linux POSIX username."""
    cleaned = username.strip()
    if not _VPS_USER_RE.match(cleaned):
        raise SecurityValidationError(
            "Invalid VPS_USER. Use lowercase letters, digits, '_' or '-'."
        )
    return cleaned


def validate_vps_path(path: str) -> str:
    """Validate absolute VPS target path and reject shallow/system root paths."""
    cleaned = path.strip()
    if not cleaned.startswith("/"):
        raise SecurityValidationError("VPS_PATH must be an absolute Linux path starting with '/'.")
    if "\x00" in cleaned or "\n" in cleaned or "\r" in cleaned:
        raise SecurityValidationError("VPS_PATH contains illegal control characters.")
    if ".." in cleaned.split("/"):
        raise SecurityValidationError("VPS_PATH must not contain '..' path traversal segments.")
    normalized = posixpath.normpath(cleaned)
    if not _SAFE_PATH_CHARS_RE.match(normalized):
        raise SecurityValidationError(
            "VPS_PATH contains unsupported characters. Use alphanumeric, '/', '.', '_', '-', '@', '+'."
        )
    posix_path = PurePosixPath(normalized)
    if is_forbidden_root_path(posix_path):
        raise SecurityValidationError(
            f"VPS_PATH {normalized!r} is too shallow or points to a protected system directory."
        )
    return normalized


def ensure_safe_subpath(base_vps_path: str, target_path: str) -> str:
    """Verify target_path is strictly inside base_vps_path before destructive operations."""
    base_norm = validate_vps_path(base_vps_path)
    if not target_path.startswith("/") or "\x00" in target_path:
        raise SecurityValidationError("Target path must be an absolute Linux path.")
    target_norm = posixpath.normpath(target_path)
    if target_norm == base_norm or not target_norm.startswith(base_norm + "/"):
        raise SecurityValidationError(
            f"Refusing destructive operation outside VPS_PATH ({base_norm}): {target_norm}"
        )
    if is_forbidden_root_path(PurePosixPath(target_norm)):
        raise SecurityValidationError(f"Refusing operation on protected path: {target_norm}")
    return target_norm


def validate_shared_relpath(relpath: str) -> str:
    """Validate a relative path intended for shared/ persistence symlinks."""
    cleaned = relpath.strip().strip("/")
    if not cleaned:
        raise SecurityValidationError("Shared item path cannot be empty.")
    if ".." in cleaned.split("/"):
        raise SecurityValidationError(f"Shared item path cannot contain '..': {relpath!r}")
    if not _SAFE_RELPATH_RE.match(cleaned):
        raise SecurityValidationError(f"Shared item path contains invalid characters: {relpath!r}")
    return cleaned


def validate_service_name(name: str) -> str:
    """Validate systemd / docker project service name."""
    cleaned = name.strip()
    if not _SAFE_SERVICE_NAME_RE.match(cleaned):
        raise SecurityValidationError(f"Invalid service name: {name!r}")
    return cleaned


def validate_domain(domain: str) -> str:
    """Validate domain name used for Nginx reverse proxy and Certbot SSL."""
    cleaned = domain.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(cleaned):
        raise SecurityValidationError(f"Invalid domain name: {domain!r}")
    return cleaned


def validate_email(email: str) -> str:
    """Validate contact email address for Let's Encrypt Certbot."""
    cleaned = email.strip()
    if not _EMAIL_RE.match(cleaned) or len(cleaned) > 254:
        raise SecurityValidationError(f"Invalid email address: {email!r}")
    return cleaned


def validate_git_url(url: str) -> str:
    """Validate HTTPS or SSH Git repository URL (blocks embedded credentials & flags)."""
    cleaned = url.strip()
    if not cleaned or cleaned.startswith("-"):
        raise SecurityValidationError("Invalid Git repository URL.")
    if any(ch in cleaned for ch in ("\x00", "\n", "\r", " ", "\t")):
        raise SecurityValidationError("Git repository URL contains illegal characters.")
    if cleaned.startswith("https://"):
        parsed = urlparse(cleaned)
        if not parsed.netloc or not parsed.path or parsed.username or parsed.password:
            raise SecurityValidationError(
                "Use HTTPS Git URL without embedded credentials; supply git_token separately."
            )
        return cleaned
    if _GIT_SSH_URL_RE.match(cleaned):
        return cleaned
    raise SecurityValidationError("Git URL must start with https://, git@, or ssh://.")


def validate_git_branch(branch: str) -> str:
    """Validate Git branch or tag name."""
    cleaned = branch.strip()
    if not _GIT_BRANCH_RE.match(cleaned) or ".." in cleaned or cleaned.endswith(".lock"):
        raise SecurityValidationError(f"Invalid Git branch/tag name: {branch!r}")
    return cleaned


def validate_release_id(release_id: str) -> str:
    """Validate release directory identifier before switching/deleting."""
    cleaned = release_id.strip()
    if not _RELEASE_ID_RE.match(cleaned) or ".." in cleaned:
        raise SecurityValidationError(f"Invalid release ID: {release_id!r}")
    return cleaned


def quote_arg(value: str) -> str:
    """Safely shell-quote a parameterized argument for remote Linux shell execution."""
    return shlex.quote(value)


def normalize_private_key(raw_key: str) -> str:
    """Normalize line endings on pasted SSH private keys from Windows (CRLF -> LF)."""
    normalized = raw_key.replace("\r\n", "\n").replace("\r", "\n").strip()
    if not normalized:
        raise SecurityValidationError("SSH private key content cannot be empty.")
    if "PRIVATE KEY" not in normalized:
        raise SecurityValidationError("SSH key does not look like a valid PEM/OpenSSH private key.")
    return normalized + "\n"


def parse_env_secrets(env_content: str) -> list[str]:
    """Extract likely secret values from .env text without over-masking ordinary config."""
    secrets: list[str] = []
    for raw_line in env_content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        raw_key, value = line.split("=", 1)
        key = raw_key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        key_upper = key.upper()
        cleaned = value.strip()
        if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {"'", '"'}:
            cleaned = cleaned[1:-1]
        if not cleaned:
            continue
        is_sensitive_key = any(marker in key_upper for marker in SENSITIVE_ENV_KEY_MARKERS)
        if not is_sensitive_key:
            if key_upper in NON_SECRET_ENV_KEYS:
                continue
            lowered = cleaned.lower()
            if lowered in NON_SECRET_ENV_VALUES:
                continue
            if cleaned.isdigit() and len(cleaned) <= 5:
                continue
        secrets.append(cleaned)
    return secrets
