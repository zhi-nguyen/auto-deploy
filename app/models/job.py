"""Pydantic schemas for deploy jobs, pipeline steps, and live log events."""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.core.constants import JOB_STATUS_PENDING, LOG_LEVEL_INFO, STEP_STATUS_PENDING
from app.models.connection import VPSConfig
from app.models.project import DeployConfig


class LogEvent(BaseModel):
    """Single redacted log line broadcast over WebSocket."""

    job_id: str
    timestamp: str
    level: str = LOG_LEVEL_INFO
    step: str = ""
    message: str


class StepProgress(BaseModel):
    """Execution status for a single pipeline step."""

    key: str
    label: str
    status: str = STEP_STATUS_PENDING
    detail: str = ""


class DeployRequest(BaseModel):
    """Full deploy invocation payload."""

    vps: VPSConfig
    deploy: DeployConfig


class DeployJobState(BaseModel):
    """Current snapshot of a deploy job."""

    job_id: str
    status: str = JOB_STATUS_PENDING
    vps_host: str
    vps_path: str
    release_id: str = ""
    created_at: str
    finished_at: str | None = None
    error: str | None = None
    steps: list[StepProgress] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
