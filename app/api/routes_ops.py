"""Phase 2 operations routes: dry-run preview, template preview, list releases, rollback."""

from __future__ import annotations

import posixpath

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from app.api.deps import require_session_http
from app.core.config import AppSettings
from app.core.constants import (
    CURRENT_SYMLINK_NAME,
    DEPLOY_MODE_DOCKER,
    MAX_PORT,
    MIN_PORT,
    RELEASES_DIR_NAME,
)
from app.core.redactor import SecretRedactor
from app.core.security import quote_arg, validate_release_id, validate_service_name
from app.infra.docker_ops import (
    find_compose_file_in_dir,
    rollback_docker_compose,
    rollback_dockerfile_container,
)
from app.infra.known_hosts import KnownHostsManager
from app.infra.native_ops import list_releases, rollback_native_release
from app.infra.ssh_client import AsyncSSHClient, HostKeyVerificationError, RemoteCommandError
from app.models.connection import VPSConfig
from app.models.job import DeployRequest
from app.models.phase3 import MonorepoComposeRequest, MonorepoComposeResponse
from app.models.project import (
    DryRunResponse,
    TemplatePreviewRequest,
    TemplatePreviewResponse,
)
from app.services.dry_run import build_dry_run_preview
from app.services.monorepo import generate_monorepo_compose
from app.services.template_gen import (
    generate_compose_yaml,
    generate_dockerfile,
    generate_nginx_proxy_snippet,
    generate_nginx_site_config,
    generate_systemd_unit,
    nginx_snippet_path,
)

router = APIRouter(
    prefix="/api/ops",
    tags=["ops"],
    dependencies=[Depends(require_session_http)],
)

_DB_ROLLBACK_WARNING = (
    "Lưu ý: Rollback chỉ khôi phục mã nguồn / image container. "
    "Các database migration có tính phá hủy (drop/rename cột) KHÔNG tự động hoàn tác."
)


class ReleaseListResponse(BaseModel):
    releases: list[str]
    current_release_id: str | None = None
    warning: str = _DB_ROLLBACK_WARNING


class RollbackRequest(BaseModel):
    vps: VPSConfig
    target_release_id: str | None = None
    mode: str = "native"
    service_name: str = "app"
    app_port: int = Field(default=8000, ge=MIN_PORT, le=MAX_PORT)
    shared_items: list[str] = Field(default_factory=list)


class RollbackResponse(BaseModel):
    success: bool
    message: str
    target_release_id: str | None = None
    warning: str = _DB_ROLLBACK_WARNING


def _get_infra(request: Request) -> tuple[AppSettings, KnownHostsManager]:
    return request.app.state.settings, request.app.state.known_hosts


@router.post("/dry-run", response_model=DryRunResponse)
async def dry_run_deploy(payload: DeployRequest) -> DryRunResponse:
    """Preview redacted commands and generated files without touching the VPS."""
    try:
        return build_dry_run_preview(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/monorepo-compose", response_model=MonorepoComposeResponse)
async def build_monorepo_compose(payload: MonorepoComposeRequest) -> MonorepoComposeResponse:
    """Generate a unified multi-service compose.yaml binding app ports to 127.0.0.1."""
    try:
        return generate_monorepo_compose(payload)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/preview-templates", response_model=TemplatePreviewResponse)
async def preview_templates(payload: TemplatePreviewRequest) -> TemplatePreviewResponse:
    """Generate Dockerfile, compose.yaml (127.0.0.1), systemd unit, and Nginx templates."""
    try:
        safe_name = validate_service_name(payload.service_name)
        current_link = posixpath.join(payload.vps_path, CURRENT_SYMLINK_NAME)
        shared_env = posixpath.join(payload.vps_path, "shared", ".env")
        domain = (payload.domain or "example.com").strip().lower()
        snip = nginx_snippet_path(domain)
        return TemplatePreviewResponse(
            dockerfile=generate_dockerfile(
                payload.stack_id,
                payload.app_port,
                payload.build_command,
                payload.start_command,
            ),
            compose_yaml=generate_compose_yaml(
                safe_name,
                payload.app_port,
                payload.shared_items,
                vps_shared_dir="../../shared",
                container_port=80 if payload.is_static else payload.app_port,
                bind_loopback=True,
            ),
            systemd_unit=generate_systemd_unit(
                safe_name,
                current_link,
                payload.start_command,
                payload.vps_user,
                shared_env,
            ),
            nginx_proxy_snippet=generate_nginx_proxy_snippet(
                payload.app_port,
                is_static=payload.is_static,
                static_root=posixpath.join(current_link, "dist") if payload.is_static else "",
            ),
            nginx_site_config=generate_nginx_site_config(domain, snip),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/releases", response_model=ReleaseListResponse)
async def get_vps_releases(vps: VPSConfig, request: Request) -> ReleaseListResponse:
    """List deployed releases on VPS (newest first) and current symlink target."""
    settings, known_hosts = _get_infra(request)
    redactor = SecretRedactor(vps.secret_values())
    try:
        async with AsyncSSHClient(
            vps,
            known_hosts,
            redactor=redactor,
            connect_timeout=settings.ssh_connect_timeout_seconds,
        ) as ssh:
            releases, current_id = await list_releases(ssh, vps.vps_path)
            return ReleaseListResponse(releases=releases, current_release_id=current_id)
    except HostKeyVerificationError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=exc.info.message) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=redactor.redact(str(exc)),
        ) from exc


@router.post("/rollback", response_model=RollbackResponse)
async def rollback_vps(payload: RollbackRequest, request: Request) -> RollbackResponse:
    """Rollback Native current symlink, Docker Compose release, or Dockerfile ':prev' container."""
    settings, known_hosts = _get_infra(request)
    redactor = SecretRedactor(payload.vps.secret_values())
    try:
        async with AsyncSSHClient(
            payload.vps,
            known_hosts,
            redactor=redactor,
            connect_timeout=settings.ssh_connect_timeout_seconds,
        ) as ssh:
            if payload.mode.lower() == DEPLOY_MODE_DOCKER:
                shared_dir = posixpath.join(payload.vps.vps_path, "shared")
                shared_env = posixpath.join(shared_dir, ".env")
                target_id = payload.target_release_id
                if not target_id:
                    releases, current_id = await list_releases(ssh, payload.vps.vps_path)
                    candidates = [r for r in releases if r != current_id]
                    if candidates:
                        target_id = candidates[0]
                if target_id:
                    safe_target_id = validate_release_id(target_id)
                    target_dir = posixpath.join(payload.vps.vps_path, RELEASES_DIR_NAME, safe_target_id)
                    if await find_compose_file_in_dir(ssh, target_dir):
                        env_probe = await ssh.run_command(
                            f"[ -f {quote_arg(shared_env)} ] && echo YES || echo NO",
                            check=False,
                        )
                        env_for_compose = shared_env if "YES" in env_probe.stdout else None
                        await rollback_docker_compose(
                            ssh,
                            payload.vps.vps_path,
                            payload.service_name,
                            safe_target_id,
                            env_file=env_for_compose,
                        )
                        return RollbackResponse(
                            success=True,
                            target_release_id=safe_target_id,
                            message=(
                                f"Rolled back Docker Compose stack '{payload.service_name}' "
                                f"to release {safe_target_id}."
                            ),
                        )
                await rollback_dockerfile_container(
                    ssh,
                    payload.service_name,
                    payload.app_port,
                    env_file=shared_env,
                    shared_items=payload.shared_items or None,
                    shared_dir=shared_dir,
                )
                return RollbackResponse(
                    success=True,
                    message=f"Rolled back Docker container '{payload.service_name}' to ':prev' tag.",
                )

            if not payload.target_release_id:
                releases, current_id = await list_releases(ssh, payload.vps.vps_path)
                candidates = [r for r in releases if r != current_id]
                if not candidates:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="No previous release available for rollback.",
                    )
                target_id = candidates[0]
            else:
                target_id = payload.target_release_id

            await rollback_native_release(
                ssh,
                payload.vps.vps_path,
                target_id,
                service_name=payload.service_name,
            )
            return RollbackResponse(
                success=True,
                target_release_id=target_id,
                message=f"Switched current symlink back to release {target_id} (systemd restarted if configured).",
            )
    except HTTPException:
        raise
    except (FileNotFoundError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=redactor.redact(str(exc)),
        ) from exc
    except (HostKeyVerificationError, RemoteCommandError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=redactor.redact(str(exc)),
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=redactor.redact(str(exc)),
        ) from exc
