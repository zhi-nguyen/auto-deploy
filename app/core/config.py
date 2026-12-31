"""Environment-based application configuration."""

from __future__ import annotations

import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.constants import (
    DEFAULT_APP_HOST,
    DEFAULT_APP_PORT,
    DEFAULT_HEALTHCHECK_INTERVAL_SECONDS,
    DEFAULT_HEALTHCHECK_TIMEOUT_SECONDS,
    DEFAULT_MAX_RELEASES_TO_KEEP,
    DEFAULT_SSH_COMMAND_TIMEOUT_SECONDS,
    DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_SSH_KEEPALIVE_INTERVAL_SECONDS,
    DEFAULT_SSH_PORT,
    SESSION_TOKEN_BYTES,
)

PROJECT_ROOT: Path = Path(__file__).resolve().parents[2]


class AppSettings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_host: str = Field(default=DEFAULT_APP_HOST)
    app_port: int = Field(default=DEFAULT_APP_PORT, ge=1, le=65535)
    auto_open_browser: bool = Field(default=True)
    app_session_token: str = Field(default="")

    ssh_connect_timeout_seconds: int = Field(
        default=DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS, ge=1, le=120
    )
    ssh_command_timeout_seconds: int = Field(
        default=DEFAULT_SSH_COMMAND_TIMEOUT_SECONDS, ge=5, le=3600
    )
    ssh_keepalive_interval_seconds: int = Field(
        default=DEFAULT_SSH_KEEPALIVE_INTERVAL_SECONDS, ge=5, le=120
    )

    healthcheck_timeout_seconds: int = Field(
        default=DEFAULT_HEALTHCHECK_TIMEOUT_SECONDS, ge=5, le=300
    )
    healthcheck_interval_seconds: int = Field(
        default=DEFAULT_HEALTHCHECK_INTERVAL_SECONDS, ge=1, le=30
    )
    max_releases_to_keep: int = Field(
        default=DEFAULT_MAX_RELEASES_TO_KEEP, ge=1, le=50
    )

    known_hosts_path: str = Field(default="data/known_hosts")
    profiles_path: str = Field(default="data/profiles.json")
    history_path: str = Field(default="data/history.json")
    log_level: str = Field(default="INFO")

    default_vps_host: str = Field(default="")
    default_vps_user: str = Field(default="")
    default_vps_port: int = Field(default=DEFAULT_SSH_PORT, ge=1, le=65535)
    default_vps_path: str = Field(default="")
    default_ssh_key_path: str = Field(default="")

    def _resolve_project_path(self, raw_path: str) -> Path:
        candidate = Path(raw_path)
        if candidate.is_absolute():
            return candidate
        return PROJECT_ROOT / candidate

    def resolved_known_hosts_path(self) -> Path:
        """Resolve known_hosts path relative to project root when relative."""
        return self._resolve_project_path(self.known_hosts_path)

    def resolved_profiles_path(self) -> Path:
        """Resolve profiles JSON path relative to project root when relative."""
        return self._resolve_project_path(self.profiles_path)

    def resolved_history_path(self) -> Path:
        """Resolve deploy history JSON path relative to project root when relative."""
        return self._resolve_project_path(self.history_path)


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Return cached application settings with an ephemeral session token if unset."""
    settings = AppSettings()
    if not settings.app_session_token.strip():
        settings.app_session_token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
    return settings
