"""VPS connection testing, TOFU host key confirmation, and defaults routes."""

from __future__ import annotations

import asyncssh
from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import require_session_http
from app.core.config import AppSettings, get_settings
from app.core.logger import get_logger
from app.core.redactor import SecretRedactor
from app.infra.known_hosts import KnownHostsManager, compute_sha256_fingerprint
from app.infra.ssh_client import (
    AsyncSSHClient,
    HostKeyVerificationError,
    fetch_server_host_key,
)
from app.infra.vps_inspector import inspect_vps
from app.models.connection import (
    ConnectionCheckResult,
    HostFingerprintInfo,
    HostTrustRequest,
    VPSConfig,
)

logger = get_logger(__name__)
router = APIRouter(
    prefix="/api/vps",
    tags=["vps"],
    dependencies=[Depends(require_session_http)],
)


def _known_hosts(request: Request) -> KnownHostsManager:
    return request.app.state.known_hosts


@router.get("/defaults")
async def get_vps_defaults(
    settings: AppSettings = Depends(get_settings),
) -> dict[str, object]:
    """Return non-secret default VPS form values from .env."""
    return {
        "vps_host": settings.default_vps_host,
        "vps_user": settings.default_vps_user,
        "vps_port": settings.default_vps_port,
        "vps_path": settings.default_vps_path,
        "ssh_key_path": settings.default_ssh_key_path,
    }


@router.post("/test-connection", response_model=ConnectionCheckResult)
async def test_connection(
    config: VPSConfig,
    request: Request,
    settings: AppSettings = Depends(get_settings),
) -> ConnectionCheckResult:
    """Verify host key via TOFU, authenticate via SSH, and inspect VPS environment."""
    known_hosts = _known_hosts(request)
    redactor = SecretRedactor(config.secret_values())
    try:
        async with AsyncSSHClient(
            config,
            known_hosts,
            redactor=redactor,
            connect_timeout=settings.ssh_connect_timeout_seconds,
            command_timeout=settings.ssh_command_timeout_seconds,
            keepalive_interval=settings.ssh_keepalive_interval_seconds,
        ) as ssh:
            return await inspect_vps(ssh, config)
    except HostKeyVerificationError as exc:
        info = exc.info
        return ConnectionCheckResult(
            connected=False,
            tofu_required=info.status == "unknown",
            host_key_mismatch=info.status == "mismatch",
            host_fingerprint=info,
            error=info.message,
        )
    except FileNotFoundError as exc:
        return ConnectionCheckResult(connected=False, error=redactor.redact(str(exc)))
    except (asyncssh.PermissionDenied,) as exc:
        logger.warning("SSH authentication failed for %s@%s", config.vps_user, config.vps_host)
        return ConnectionCheckResult(
            connected=False,
            error="SSH authentication failed. Verify VPS_USER, SSH_KEY, and passphrase.",
        )
    except (asyncssh.Error, TimeoutError, OSError, ValueError) as exc:
        safe_err = redactor.redact(str(exc))
        logger.warning("SSH connection check failed: %s", safe_err)
        return ConnectionCheckResult(
            connected=False,
            error=f"Connection failed: {safe_err}",
        )


@router.post("/trust-host", response_model=HostFingerprintInfo)
async def trust_host(
    payload: HostTrustRequest,
    request: Request,
    settings: AppSettings = Depends(get_settings),
) -> HostFingerprintInfo:
    """Re-fetch remote SSH host key and pin it only if fingerprint matches user confirmation."""
    known_hosts = _known_hosts(request)
    try:
        server_key = await fetch_server_host_key(
            payload.host,
            payload.port,
            timeout=settings.ssh_connect_timeout_seconds,
        )
    except (asyncssh.Error, TimeoutError, OSError, ConnectionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Unable to fetch SSH host key: {exc}",
        ) from exc

    actual_fp = compute_sha256_fingerprint(server_key)
    if actual_fp != payload.expected_fingerprint:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Fingerprint changed during confirmation! "
                f"Expected {payload.expected_fingerprint}, got {actual_fp}."
            ),
        )

    return known_hosts.pin_key(payload.host, payload.port, server_key)
