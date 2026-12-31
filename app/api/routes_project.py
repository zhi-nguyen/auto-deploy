"""Project folder picker and stack detection routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import require_session_http
from app.models.phase3 import MonorepoScanResult
from app.models.project import FolderScanRequest, FolderSelectResult, StackInfo
from app.services.folder_picker import pick_local_folder
from app.services.monorepo import scan_monorepo
from app.services.stack_detector import detect_stack

router = APIRouter(
    prefix="/api/project",
    tags=["project"],
    dependencies=[Depends(require_session_http)],
)


@router.post("/pick-folder", response_model=FolderSelectResult)
async def select_folder() -> FolderSelectResult:
    """Open native Windows folder dialog in an isolated subprocess."""
    return await pick_local_folder()


@router.post("/scan", response_model=StackInfo)
async def scan_project(payload: FolderScanRequest) -> StackInfo:
    """Analyze a local project directory and detect its tech stack."""
    try:
        return detect_stack(payload.local_path)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to scan directory: {exc}",
        ) from exc


@router.post("/scan-monorepo", response_model=MonorepoScanResult)
async def scan_monorepo_project(payload: FolderScanRequest) -> MonorepoScanResult:
    """Detect sibling services inside a local monorepo directory."""
    try:
        return scan_monorepo(payload.local_path)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to scan monorepo: {exc}",
        ) from exc
