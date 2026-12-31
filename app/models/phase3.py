"""Pydantic schemas for Phase 3: host profiles, deploy history, and monorepo."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from app.core.constants import DEFAULT_SSH_PORT, MAX_PORT, MIN_PORT
from app.core.security import (
    validate_domain,
    validate_service_name,
    validate_vps_host,
    validate_vps_path,
    validate_vps_user,
)
from app.models.job import LogEvent
from app.models.project import StackInfo


class HostProfile(BaseModel):
    """Non-secret VPS connection profile persisted to data/profiles.json."""

    profile_id: str
    name: str
    vps_host: str
    vps_user: str
    vps_port: int = Field(default=DEFAULT_SSH_PORT, ge=MIN_PORT, le=MAX_PORT)
    vps_path: str
    ssh_key_path: str | None = None
    service_name: str = "app"
    domain: str | None = None
    has_saved_secrets: bool = False
    updated_at: str = ""


class HostProfileSaveRequest(BaseModel):
    """Payload to create/update a host profile (secrets go ONLY to OS Keyring)."""

    profile_id: str | None = None
    name: str = Field(..., min_length=1, max_length=64)
    vps_host: str
    vps_user: str
    vps_port: int = Field(default=DEFAULT_SSH_PORT, ge=MIN_PORT, le=MAX_PORT)
    vps_path: str
    ssh_key_path: str | None = None
    service_name: str = "app"
    domain: str | None = None
    save_secrets_to_keyring: bool = True
    ssh_passphrase: str | None = None
    sudo_password: str | None = None
    git_token: str | None = None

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

    @field_validator("service_name")
    @classmethod
    def _check_service(cls, value: str) -> str:
        return validate_service_name(value)

    @field_validator("domain")
    @classmethod
    def _check_domain(cls, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        return validate_domain(value)


class ProfileSecretsResponse(BaseModel):
    """Secrets fetched from OS Keyring when loading a profile."""

    profile_id: str
    keyring_available: bool
    ssh_passphrase: str | None = None
    sudo_password: str | None = None
    git_token: str | None = None
    message: str | None = None


class DeployHistorySummary(BaseModel):
    """Compact record of a finished deploy job."""

    job_id: str
    status: str
    vps_host: str
    vps_path: str
    release_id: str
    stack_id: str = ""
    service_name: str = ""
    deploy_mode: str = ""
    created_at: str
    finished_at: str | None = None
    error: str | None = None
    warnings: list[str] = Field(default_factory=list)


class DeployHistoryDetail(DeployHistorySummary):
    """Deploy history record including redacted log events."""

    logs: list[LogEvent] = Field(default_factory=list)


class MonorepoServiceInfo(BaseModel):
    """Single detected service inside a monorepo."""

    name: str
    relative_path: str
    stack: StackInfo
    detected_addons: list[str] = Field(default_factory=list)


class MonorepoScanResult(BaseModel):
    """Result of scanning a local directory for multi-service monorepo layouts."""

    is_monorepo: bool
    root_path: str
    services: list[MonorepoServiceInfo] = Field(default_factory=list)
    suggested_addons: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class MonorepoComposeRequest(BaseModel):
    """Payload to generate a unified multi-service compose.yaml."""

    services: list[MonorepoServiceInfo]
    include_redis: bool = False
    include_postgres: bool = False
    bind_loopback: bool = True


class MonorepoComposeResponse(BaseModel):
    """Generated multi-service compose.yaml and per-service Dockerfile map."""

    compose_yaml: str
    dockerfiles: dict[str, str] = Field(default_factory=dict)
