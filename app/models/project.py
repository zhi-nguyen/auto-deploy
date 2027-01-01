"""Pydantic schemas for local project scanning and stack detection."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from app.core.constants import (
    DEFAULT_SHARED_ITEMS,
    DEPLOY_MODE_DOCKER,
    DEPLOY_MODE_NATIVE,
    MAX_PORT,
    MIN_PORT,
    RESERVED_NGINX_PORTS,
    SOURCE_TYPE_GIT,
    SOURCE_TYPE_LOCAL,
)
from app.core.security import (
    normalize_private_key,
    validate_domain,
    validate_email,
    validate_git_branch,
    validate_git_url,
    validate_service_name,
    validate_shared_relpath,
    validate_vps_path,
    validate_vps_user,
)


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

    source_type: str = Field(default=SOURCE_TYPE_LOCAL)
    local_path: str = Field(default="", max_length=1024)
    git_repo_url: str | None = Field(default=None, max_length=512)
    git_branch: str = Field(default="main", max_length=128)
    git_deploy_key_content: str | None = Field(default=None)
    git_token: str | None = Field(default=None)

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

    # Phase 2 automation options
    auto_install_docker: bool = False
    generate_docker_templates: bool = False
    custom_dockerfile: str | None = None
    custom_compose: str | None = None
    extra_dockerfiles: dict[str, str] = Field(default_factory=dict)
    nginx_enabled: bool = False
    domain: str | None = None
    ssl_enabled: bool = False
    ssl_email: str | None = None
    prune_enabled: bool = True
    prune_docker_images: bool = False
    local_build_enabled: bool = False
    local_build_output_dir: str | None = None

    @field_validator("source_type")
    @classmethod
    def _check_source_type(cls, value: str) -> str:
        st = value.strip().lower()
        if st not in {SOURCE_TYPE_LOCAL, SOURCE_TYPE_GIT}:
            raise ValueError(f"Unsupported source_type: {value!r}")
        return st

    @field_validator("deploy_mode")
    @classmethod
    def _check_mode(cls, value: str) -> str:
        mode = value.strip().lower()
        if mode not in {DEPLOY_MODE_DOCKER, DEPLOY_MODE_NATIVE}:
            raise ValueError(f"Unsupported deploy_mode: {value!r}")
        return mode

    @field_validator("service_name")
    @classmethod
    def _check_service_name(cls, value: str) -> str:
        return validate_service_name(value)

    @field_validator("shared_items")
    @classmethod
    def _check_shared_items(cls, items: list[str]) -> list[str]:
        return [validate_shared_relpath(item) for item in items if item.strip()]

    @field_validator("extra_dockerfiles")
    @classmethod
    def _check_extra_dockerfiles(cls, files: dict[str, str]) -> dict[str, str]:
        validated: dict[str, str] = {}
        for rel_path, content in files.items():
            safe_rel = validate_shared_relpath(rel_path)
            if not safe_rel.endswith("Dockerfile"):
                raise ValueError(f"extra_dockerfiles key must target a Dockerfile: {rel_path!r}")
            validated[safe_rel] = content
        return validated

    @field_validator("healthcheck_path")
    @classmethod
    def _check_healthcheck_path(cls, value: str) -> str:
        cleaned = value.strip() or "/"
        if not cleaned.startswith("/"):
            return "/" + cleaned
        return cleaned

    @field_validator("git_branch")
    @classmethod
    def _check_git_branch(cls, value: str) -> str:
        return validate_git_branch(value) if value.strip() else "main"

    @field_validator("git_repo_url")
    @classmethod
    def _check_git_url(cls, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        return validate_git_url(value)

    @field_validator("git_deploy_key_content")
    @classmethod
    def _check_git_key(cls, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        return normalize_private_key(value)

    @field_validator("domain")
    @classmethod
    def _check_domain(cls, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        return validate_domain(value)

    @field_validator("ssl_email")
    @classmethod
    def _check_ssl_email(cls, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        return validate_email(value)

    def secret_values(self) -> list[str]:
        """Return sensitive deploy config values that must always be redacted from logs."""
        values: list[str] = []
        if self.git_token:
            values.append(self.git_token)
        if self.git_deploy_key_content:
            values.append(self.git_deploy_key_content)
            for line in self.git_deploy_key_content.splitlines():
                if len(line.strip()) >= 16 and "PRIVATE KEY" not in line:
                    values.append(line.strip())
        return values

    def validate_source_requirements(self) -> None:
        """Raise ValueError when required fields for the selected source/options are missing."""
        if self.source_type == SOURCE_TYPE_LOCAL and not self.local_path.strip():
            raise ValueError("local_path is required when source_type is 'local'.")
        if self.source_type == SOURCE_TYPE_GIT and not self.git_repo_url:
            raise ValueError("git_repo_url is required when source_type is 'git'.")
        if self.nginx_enabled and not self.domain:
            raise ValueError("domain is required when Nginx reverse proxy is enabled.")
        if self.ssl_enabled and (not self.nginx_enabled or not self.domain or not self.ssl_email):
            raise ValueError("SSL requires Nginx enabled, a valid domain, and ssl_email.")
        if (
            self.deploy_mode == DEPLOY_MODE_DOCKER
            and self.nginx_enabled
            and self.app_port in RESERVED_NGINX_PORTS
        ):
            raise ValueError(
                f"Docker host port {self.app_port} conflicts with Nginx. "
                "Set App Port to a non-80/443 port (e.g. 8080) when running behind Nginx."
            )


class TemplatePreviewRequest(BaseModel):
    """Input to generate Dockerfile, compose.yaml, systemd unit, and Nginx templates."""

    stack_id: str
    service_name: str = "app"
    app_port: int = Field(default=8000, ge=MIN_PORT, le=MAX_PORT)
    vps_path: str = "/var/www/app"
    vps_user: str = "ubuntu"
    build_command: str = ""
    start_command: str = ""
    shared_items: list[str] = Field(default_factory=lambda: list(DEFAULT_SHARED_ITEMS))
    domain: str | None = None
    is_static: bool = False

    @field_validator("vps_path")
    @classmethod
    def _check_vps_path(cls, value: str) -> str:
        return validate_vps_path(value)

    @field_validator("vps_user")
    @classmethod
    def _check_vps_user(cls, value: str) -> str:
        return validate_vps_user(value)


class TemplatePreviewResponse(BaseModel):
    """Generated deployment templates for review/editing before deploy."""

    dockerfile: str
    compose_yaml: str
    systemd_unit: str
    nginx_proxy_snippet: str
    nginx_site_config: str


class DryRunResponse(BaseModel):
    """Preview of redacted commands and generated files prior to executing deploy."""

    commands: list[str]
    warnings: list[str] = Field(default_factory=list)
    generated_templates: dict[str, str] = Field(default_factory=dict)
