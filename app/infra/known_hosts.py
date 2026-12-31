"""TOFU SSH known_hosts store so the app never runs with known_hosts=None."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import asyncssh

from app.core.constants import DEFAULT_SSH_PORT
from app.models.connection import HostFingerprintInfo


def compute_sha256_fingerprint(key: asyncssh.SSHKey) -> str:
    """Return OpenSSH-style SHA256 fingerprint string for an SSH public key."""
    digest = hashlib.sha256(key.encode_ssh_public()).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def _host_entry_label(host: str, port: int) -> str:
    if port == DEFAULT_SSH_PORT:
        return host
    return f"[{host}]:{port}"


class KnownHostsManager:
    """Manages an isolated known_hosts file using Trust On First Use (TOFU)."""

    def __init__(self, path: Path) -> None:
        self._path = path

    @property
    def path(self) -> Path:
        return self._path

    def ensure_file(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        if not self._path.exists():
            self._path.touch(mode=0o600)

    def _load_trusted_keys(self, host: str, port: int) -> list[asyncssh.SSHKey]:
        if not self._path.exists() or self._path.stat().st_size == 0:
            return []
        known = asyncssh.read_known_hosts(str(self._path))
        lookup_host = _host_entry_label(host, port)
        trusted, *_ = known.match(lookup_host, "", port)
        if trusted:
            return list(trusted)
        trusted_plain, *_ = known.match(host, "", port)
        return list(trusted_plain)

    def verify_key(
        self,
        host: str,
        port: int,
        server_key: asyncssh.SSHKey,
    ) -> HostFingerprintInfo:
        """Compare server public key against pinned known_hosts entries."""
        fingerprint = compute_sha256_fingerprint(server_key)
        key_type = server_key.get_algorithm()
        trusted_keys = self._load_trusted_keys(host, port)

        if not trusted_keys:
            return HostFingerprintInfo(
                host=host,
                port=port,
                key_type=key_type,
                fingerprint_sha256=fingerprint,
                status="unknown",
                message=(
                    f"First connection to {host}:{port}. "
                    f"Verify fingerprint {fingerprint} before trusting."
                ),
            )

        trusted_fingerprints = [compute_sha256_fingerprint(k) for k in trusted_keys]
        if fingerprint in trusted_fingerprints:
            return HostFingerprintInfo(
                host=host,
                port=port,
                key_type=key_type,
                fingerprint_sha256=fingerprint,
                status="trusted",
                expected_fingerprint=fingerprint,
                message="Host key matches pinned known_hosts entry.",
            )

        return HostFingerprintInfo(
            host=host,
            port=port,
            key_type=key_type,
            fingerprint_sha256=fingerprint,
            status="mismatch",
            expected_fingerprint=trusted_fingerprints[0],
            message=(
                f"WARNING: Host key mismatch for {host}:{port}! "
                f"Expected {trusted_fingerprints[0]}, received {fingerprint}. "
                "Possible MITM attack or VPS reinstall."
            ),
        )

    def pin_key(self, host: str, port: int, server_key: asyncssh.SSHKey) -> HostFingerprintInfo:
        """Persist a verified server public key into the isolated known_hosts file."""
        self.ensure_file()
        label = _host_entry_label(host, port)
        public_line = server_key.export_public_key("openssh").decode("ascii").strip()
        existing = self._path.read_text(encoding="utf-8") if self._path.exists() else ""
        entry = f"{label} {public_line}\n"
        if entry.strip() not in existing.splitlines():
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(entry)
        fingerprint = compute_sha256_fingerprint(server_key)
        return HostFingerprintInfo(
            host=host,
            port=port,
            key_type=server_key.get_algorithm(),
            fingerprint_sha256=fingerprint,
            status="trusted",
            expected_fingerprint=fingerprint,
            message=f"Pinned host key for {label}.",
        )
