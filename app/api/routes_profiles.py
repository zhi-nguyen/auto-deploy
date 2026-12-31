"""Host profiles API (non-secret JSON metadata + OS Keyring secrets)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import require_session_http
from app.models.phase3 import (
    HostProfile,
    HostProfileSaveRequest,
    ProfileSecretsResponse,
)
from app.services.profile_service import ProfileService

router = APIRouter(
    prefix="/api/profiles",
    tags=["profiles"],
    dependencies=[Depends(require_session_http)],
)


def _profile_service(request: Request) -> ProfileService:
    return request.app.state.profile_service


@router.get("", response_model=list[HostProfile])
async def list_profiles(request: Request) -> list[HostProfile]:
    """List saved VPS profiles (never contains secret values)."""
    return _profile_service(request).list_profiles()


@router.post("", response_model=HostProfile, status_code=status.HTTP_201_CREATED)
async def save_profile(
    payload: HostProfileSaveRequest,
    request: Request,
) -> HostProfile:
    """Create or update a VPS profile (secrets stored only in OS Keyring)."""
    return _profile_service(request).save_profile(payload)


@router.get("/{profile_id}/secrets", response_model=ProfileSecretsResponse)
async def get_profile_secrets(profile_id: str, request: Request) -> ProfileSecretsResponse:
    """Retrieve secrets associated with a profile from OS Keyring."""
    return _profile_service(request).get_profile_secrets(profile_id)


@router.delete("/{profile_id}")
async def delete_profile(profile_id: str, request: Request) -> dict[str, bool]:
    """Delete a saved profile and remove its OS Keyring entries."""
    deleted = _profile_service(request).delete_profile(profile_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found.")
    return {"deleted": True}
