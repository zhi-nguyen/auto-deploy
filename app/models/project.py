"""Pydantic schemas for local project scanning and stack detection."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from app.core.constants import (
    DEFAULT_SHARED_ITEMS,
    DEPLOY_MODE_DOCKER,
    DEPLOY_MODE_NATIVE,
    MAX_PORT,
    MIN_PORT,
)
from app.core.security import validate_shared_relpath


class FolderScanRequest(BaseModel):
    """Request payload to inspect a local project folder."""

    local_path: str = Field(..., min_length=1, max_length=1024)


class FolderSelectResult(BaseModel):
    """Response from native OS folder picker subprocess."""

    selected: bool
    path: str | None = None
    message: str | None = None


class StackInfo(BaseModel):
    """Detected tech stack and editable deployment commands."""

    stack_id: str
    stack_label: str
    confidence: str = "high"  # "high" | "medium" | "low"
    recommended_mode: str = DEPLOY_MODE_NATIVE  # "docker" | "native"
    markers_found: list[str] = Field(default_factory=list)
    compose_file: str | None = None
    dockerfile_path: str | None = None
    install_command: str = ""
    build_command: str = ""
    start_command: str = ""
    app_port: int = Field(default=8000, ge=MIN_PORT, le=MAX_PORT)
    healthcheck_path: str = "/"
    shared_items: list[str] = Field(default_factory=lambda: list(DEFAULT_SHARED_ITEMS))
    notes: list[str] = Field(default_factory=list)


class DeployConfig(BaseModel):
    """Editable deploy configuration confirmed by the user."""

    local_path: str = Field(..., min_length=1, max_length=1024)
    deploy_mode: str = Field(default=DEPLOY_MODE_NATIVE)
    stack_id: str = Field(..., min_length=1, max_length=64)
    service_name: str = Field(default="app", min_length=1, max_length=64)
    compose_file: str | None = None
    install_command: str = ""
    build_command: str = ""
    start_command: str = ""
    app_port: int = Field(default=8000, ge=MIN_PORT, le=MAX_PORT)
    healthcheck_path: str = "/"
    healthcheck_enabled: bool = True
    env_content: str = ""
    shared_items: list[str] = Field(default_factory=lambda: list(DEFAULT_SHARED_ITEMS))

    @field_validator("deploy_mode")
    @classmethod
    def _check_mode(cls, value: str) -> str:
        mode = value.strip().lower()
        if mode not in {DEPLOY_MODE_DOCKER, DEPLOY_MODE_NATIVE}:
            raise ValueError(f"Unsupported deploy_mode: {value!r}")
        return mode

    @field_validator("shared_items")
    @classmethod
    def _check_shared_items(cls, items: list[str]) -> list[str]:
        return [validate_shared_relpath(item) for item in items if item.strip()]

    @field_validator("healthcheck_path")
    @classmethod
    def _check_healthcheck_path(cls, value: str) -> str:
        cleaned = value.strip() or "/"
        if not cleaned.startswith("/"):
            return "/" + cleaned
        return cleaned
