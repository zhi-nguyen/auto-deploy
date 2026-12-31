"""Pydantic schemas for VPS connection, TOFU host trust, and inspection."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.constants import DEFAULT_SSH_PORT, MAX_PORT, MIN_PORT, OS_FAMILY_DEBIAN
from app.core.security import (
    normalize_private_key,
    validate_vps_host,
    validate_vps_path,
    validate_vps_user,
)


class VPSConfig(BaseModel):
    """Validated SSH connection parameters."""

    vps_host: str = Field(..., min_length=1, max_length=253)
    vps_user: str = Field(..., min_length=1, max_length=32)
    vps_port: int = Field(default=DEFAULT_SSH_PORT, ge=MIN_PORT, le=MAX_PORT)
    vps_path: str = Field(..., min_length=3, max_length=512)
    ssh_key_path: str | None = Field(default=None)
    ssh_key_content: str | None = Field(default=None)
    ssh_passphrase: str | None = Field(default=None)
    sudo_password: str | None = Field(default=None)

    @field_validator("vps_host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        return validate_vps_host(value)

    @field_validator("vps_user")
    @classmethod
    def _check_user(cls, value: str) -> str:
        return validate_vps_user(value)

    @field_validator("vps_path")
    @classmethod
    def _check_path(cls, value: str) -> str:
        return validate_vps_path(value)

    @model_validator(mode="after")
    def _check_key_provided(self) -> VPSConfig:
        has_path = bool(self.ssh_key_path and self.ssh_key_path.strip())
        has_content = bool(self.ssh_key_content and self.ssh_key_content.strip())
        if not has_path and not has_content:
            raise ValueError("Provide either ssh_key_path or ssh_key_content.")
        if has_content and self.ssh_key_content is not None:
            self.ssh_key_content = normalize_private_key(self.ssh_key_content)
        if has_path and self.ssh_key_path is not None:
            self.ssh_key_path = self.ssh_key_path.strip()
        return self

    def lock_key(self) -> tuple[str, str]:
        """Return unique concurrency-lock identifier for this target."""
        return (self.vps_host.lower(), self.vps_path)

    def secret_values(self) -> list[str]:
        """Return sensitive values that must always be redacted from logs."""
        values: list[str] = []
        if self.ssh_passphrase:
            values.append(self.ssh_passphrase)
        if self.sudo_password:
            values.append(self.sudo_password)
        if self.ssh_key_content:
            values.append(self.ssh_key_content)
            for line in self.ssh_key_content.splitlines():
                if len(line.strip()) >= 16 and "PRIVATE KEY" not in line:
                    values.append(line.strip())
        return values


class HostFingerprintInfo(BaseModel):
    """SSH server host key fingerprint info returned for TOFU verification."""

    host: str
    port: int
    key_type: str
    fingerprint_sha256: str
    status: str  # "trusted" | "unknown" | "mismatch"
    expected_fingerprint: str | None = None
    message: str


class HostTrustRequest(BaseModel):
    """Explicit user confirmation to pin an SSH host key via TOFU."""

    host: str = Field(..., min_length=1, max_length=253)
    port: int = Field(default=DEFAULT_SSH_PORT, ge=MIN_PORT, le=MAX_PORT)
    expected_fingerprint: str = Field(..., min_length=10, max_length=256)

    @field_validator("host")
    @classmethod
    def _check_host(cls, value: str) -> str:
        return validate_vps_host(value)


class ToolAvailability(BaseModel):
    """Presence and version summary of common VPS deployment tools."""

    git: str | None = None
    docker: str | None = None
    docker_compose: str | None = None
    nginx: str | None = None
    certbot: str | None = None
    node: str | None = None
    python3: str | None = None
    pm2: str | None = None
    systemctl: str | None = None


class UfwStatus(BaseModel):
    """Firewall status parsed from ufw."""

    installed: bool = False
    active: bool = False
    allows_80: bool = False
    allows_443: bool = False
    raw_summary: str = ""


class ConnectionCheckResult(BaseModel):
    """Result of SSH pre-flight inspection."""

    connected: bool
    tofu_required: bool = False
    host_key_mismatch: bool = False
    host_fingerprint: HostFingerprintInfo | None = None
    os_id: str = ""
    os_pretty_name: str = ""
    os_family: str = OS_FAMILY_DEBIAN
    os_supported: bool = True
    cpu_cores: int = 0
    ram_total_mb: int = 0
    ram_available_mb: int = 0
    swap_total_mb: int = 0
    disk_free_mb: int = 0
    is_root: bool = False
    sudo_nopasswd: bool = False
    path_exists: bool = False
    path_writable: bool = False
    ufw: UfwStatus = Field(default_factory=UfwStatus)
    tools: ToolAvailability = Field(default_factory=ToolAvailability)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None
