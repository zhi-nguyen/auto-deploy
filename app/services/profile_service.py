"""Host profile store keeping non-secret metadata in JSON and secrets in OS Keyring."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from app.core.constants import KEYRING_SERVICE_NAME
from app.core.logger import get_logger
from app.models.phase3 import (
    HostProfile,
    HostProfileSaveRequest,
    ProfileSecretsResponse,
)

logger = get_logger(__name__)

_SECRET_FIELDS = ("ssh_passphrase", "sudo_password", "git_token")


class KeyringBackend(Protocol):
    """Minimal protocol so tests can inject an in-memory keyring backend."""

    def get_password(self, service: str, username: str) -> str | None: ...
    def set_password(self, service: str, username: str, password: str) -> None: ...
    def delete_password(self, service: str, username: str) -> None: ...


class _SystemKeyringAdapter:
    """Wraps Python keyring library with graceful fallback when unavailable."""

    def __init__(self) -> None:
        try:
            import keyring  # type: ignore[import-not-found]
            from keyring.errors import KeyringError  # type: ignore[import-not-found]

            self._keyring = keyring
            self._error_cls: type[Exception] = KeyringError
            self.available = True
        except ImportError:
            self._keyring = None
            self._error_cls = Exception
            self.available = False

    def get_password(self, service: str, username: str) -> str | None:
        if not self.available or self._keyring is None:
            return None
        try:
            return self._keyring.get_password(service, username)
        except self._error_cls:
            return None

    def set_password(self, service: str, username: str, password: str) -> None:
        if not self.available or self._keyring is None:
            raise RuntimeError("OS Keyring backend is not available.")
        self._keyring.set_password(service, username, password)

    def delete_password(self, service: str, username: str) -> None:
        if not self.available or self._keyring is None:
            return
        try:
            self._keyring.delete_password(service, username)
        except self._error_cls:
            pass


def _secret_account_key(profile_id: str, field_name: str) -> str:
    return f"{profile_id}:{field_name}"


class ProfileService:
    """Manages saved VPS profiles without ever writing plaintext secrets to disk."""

    def __init__(
        self,
        profiles_path: Path,
        keyring_backend: KeyringBackend | None = None,
    ) -> None:
        self._path = profiles_path
        if keyring_backend is not None:
            self._keyring: KeyringBackend = keyring_backend
            self._keyring_available = True
        else:
            adapter = _SystemKeyringAdapter()
            self._keyring = adapter
            self._keyring_available = adapter.available

    def _read_all(self) -> list[dict[str, object]]:
        if not self._path.is_file():
            return []
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            logger.warning("Could not parse profiles file %s; returning empty list.", self._path)
            return []

    def _write_all(self, items: list[dict[str, object]]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(items, indent=2, ensure_ascii=False)
        fd, tmp_name = tempfile.mkstemp(prefix=".profiles_", suffix=".tmp", dir=str(self._path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, self._path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def list_profiles(self) -> list[HostProfile]:
        return [HostProfile.model_validate(item) for item in self._read_all()]

    def save_profile(self, payload: HostProfileSaveRequest) -> HostProfile:
        profile_id = (payload.profile_id or "").strip() or uuid.uuid4().hex[:10]
        saved_any_secret = False

        if payload.save_secrets_to_keyring and self._keyring_available:
            for field_name in _SECRET_FIELDS:
                secret_val = getattr(payload, field_name)
                if secret_val:
                    try:
                        self._keyring.set_password(
                            KEYRING_SERVICE_NAME,
                            _secret_account_key(profile_id, field_name),
                            secret_val,
                        )
                        saved_any_secret = True
                    except Exception as exc:
                        logger.warning("Failed storing %s in OS Keyring: %s", field_name, type(exc).__name__)
        elif payload.save_secrets_to_keyring and not self._keyring_available:
            logger.warning("OS Keyring unavailable; secrets were NOT saved to disk.")

        if not saved_any_secret and self._keyring_available:
            saved_any_secret = any(
                bool(
                    self._keyring.get_password(
                        KEYRING_SERVICE_NAME,
                        _secret_account_key(profile_id, field_name),
                    )
                )
                for field_name in _SECRET_FIELDS
            )

        # Explicitly omit secret fields from the persisted JSON object.
        profile = HostProfile(
            profile_id=profile_id,
            name=payload.name.strip(),
            vps_host=payload.vps_host,
            vps_user=payload.vps_user,
            vps_port=payload.vps_port,
            vps_path=payload.vps_path,
            ssh_key_path=(payload.ssh_key_path or "").strip() or None,
            service_name=payload.service_name,
            domain=payload.domain,
            has_saved_secrets=saved_any_secret,
            updated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )

        items = [item for item in self._read_all() if item.get("profile_id") != profile_id]
        items.append(profile.model_dump())
        items.sort(key=lambda item: str(item.get("name", "")).lower())
        self._write_all(items)
        return profile

    def get_profile_secrets(self, profile_id: str) -> ProfileSecretsResponse:
        if not self._keyring_available:
            return ProfileSecretsResponse(
                profile_id=profile_id,
                keyring_available=False,
                message="OS Keyring unavailable; enter secrets manually in RAM.",
            )
        return ProfileSecretsResponse(
            profile_id=profile_id,
            keyring_available=True,
            ssh_passphrase=self._keyring.get_password(
                KEYRING_SERVICE_NAME, _secret_account_key(profile_id, "ssh_passphrase")
            ),
            sudo_password=self._keyring.get_password(
                KEYRING_SERVICE_NAME, _secret_account_key(profile_id, "sudo_password")
            ),
            git_token=self._keyring.get_password(
                KEYRING_SERVICE_NAME, _secret_account_key(profile_id, "git_token")
            ),
        )

    def delete_profile(self, profile_id: str) -> bool:
        existing = self._read_all()
        remaining = [item for item in existing if item.get("profile_id") != profile_id]
        if len(remaining) == len(existing):
            return False
        self._write_all(remaining)
        if self._keyring_available:
            for field_name in _SECRET_FIELDS:
                self._keyring.delete_password(
                    KEYRING_SERVICE_NAME, _secret_account_key(profile_id, field_name)
                )
        return True
