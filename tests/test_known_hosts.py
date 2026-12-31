"""Unit tests for TOFU SSH known_hosts manager."""

from __future__ import annotations

from pathlib import Path

import asyncssh

from app.infra.known_hosts import KnownHostsManager


def test_tofu_unknown_pin_trusted_and_mismatch(tmp_path: Path) -> None:
    kh_file = tmp_path / "known_hosts"
    manager = KnownHostsManager(kh_file)

    key_1 = asyncssh.generate_private_key("ssh-ed25519")
    key_2 = asyncssh.generate_private_key("ssh-ed25519")

    first = manager.verify_key("203.0.113.10", 2222, key_1)
    assert first.status == "unknown"

    pinned = manager.pin_key("203.0.113.10", 2222, key_1)
    assert pinned.status == "trusted"

    second = manager.verify_key("203.0.113.10", 2222, key_1)
    assert second.status == "trusted"

    tampered = manager.verify_key("203.0.113.10", 2222, key_2)
    assert tampered.status == "mismatch"
    assert tampered.expected_fingerprint == pinned.fingerprint_sha256
