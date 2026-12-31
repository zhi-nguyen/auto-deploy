"""Deploy history API returning persisted metadata and redacted log snapshots."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import require_session_http
from app.models.phase3 import DeployHistoryDetail, DeployHistorySummary
from app.services.history_service import HistoryService

router = APIRouter(
    prefix="/api/history",
    tags=["history"],
    dependencies=[Depends(require_session_http)],
)


def _history_service(request: Request) -> HistoryService:
    return request.app.state.history_service


@router.get("", response_model=list[DeployHistorySummary])
async def list_history(request: Request) -> list[DeployHistorySummary]:
    """List past deploy job summaries (newest first)."""
    return _history_service(request).list_history()


@router.get("/{job_id}", response_model=DeployHistoryDetail)
async def get_history_detail(job_id: str, request: Request) -> DeployHistoryDetail:
    """Retrieve a past deploy job including redacted log events."""
    detail = _history_service(request).get_detail(job_id)
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="History entry not found.")
    return detail


@router.delete("/{job_id}")
async def delete_history_entry(job_id: str, request: Request) -> dict[str, bool]:
    """Delete a deploy history record."""
    deleted = _history_service(request).delete_entry(job_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="History entry not found.")
    return {"deleted": True}
