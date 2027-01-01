"""Deployment job lifecycle routes: start, status, logs, cancel."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import require_session_http
from app.models.job import DeployJobState, DeployRequest, LogEvent
from app.services.deploy_service import DeployLockConflictError, DeployService

router = APIRouter(
    prefix="/api/deploy",
    tags=["deploy"],
    dependencies=[Depends(require_session_http)],
)


def _deploy_service(request: Request) -> DeployService:
    return request.app.state.deploy_service


@router.post("/start", response_model=DeployJobState, status_code=status.HTTP_202_ACCEPTED)
async def start_deploy(
    payload: DeployRequest,
    request: Request,
) -> DeployJobState:
    """Queue a new deploy job (rejected with 409 if target is locked)."""
    service = _deploy_service(request)
    try:
        return await service.start_deploy(payload)
    except DeployLockConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/{job_id}", response_model=DeployJobState)
async def get_deploy_status(job_id: str, request: Request) -> DeployJobState:
    """Return current job state and pipeline steps."""
    state = _deploy_service(request).get_job_state(job_id)
    if state is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Deploy job not found.")
    return state


@router.get("/{job_id}/logs", response_model=list[LogEvent])
async def get_deploy_logs(job_id: str, request: Request) -> list[LogEvent]:
    """Return buffered redacted log events for a job."""
    service = _deploy_service(request)
    if service.get_job_state(job_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Deploy job not found.")
    return service.get_job_logs(job_id)


@router.post("/{job_id}/cancel", response_model=DeployJobState)
async def cancel_deploy(job_id: str, request: Request) -> DeployJobState:
    """Trigger remote cancellation for a running deploy job."""
    state = await _deploy_service(request).cancel_deploy(job_id)
    if state is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Deploy job not found.")
    return state
