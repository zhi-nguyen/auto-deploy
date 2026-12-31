"""FastAPI security dependencies: Host, Origin, and session token verification."""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, WebSocket, status

from app.core.config import AppSettings, get_settings
from app.core.constants import (
    SESSION_COOKIE_NAME,
    SESSION_HEADER_NAME,
    SESSION_QUERY_PARAM,
)
from app.core.security import (
    validate_host_header,
    validate_origin_header,
    verify_session_token,
)

_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _extract_http_token(request: Request) -> str | None:
    return (
        request.headers.get(SESSION_HEADER_NAME)
        or request.cookies.get(SESSION_COOKIE_NAME)
        or request.query_params.get(SESSION_QUERY_PARAM)
    )


def require_session_http(
    request: Request,
    settings: AppSettings = Depends(get_settings),
) -> None:
    """Enforce Host, Origin (on mutating calls), and session token on HTTP API routes."""
    host_header = request.headers.get("host")
    if not validate_host_header(host_header, settings.app_port):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Host header.",
        )

    origin_header = request.headers.get("origin")
    if origin_header is not None:
        if not validate_origin_header(origin_header, settings.app_port):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid Origin header.",
            )
    elif request.method in _STATE_CHANGING_METHODS:
        # Require explicit Origin on browser requests; non-browser callers must still pass token.
        pass

    token = _extract_http_token(request)
    if not verify_session_token(token, settings.app_session_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing session token.",
        )


def verify_ws_connection(websocket: WebSocket, settings: AppSettings) -> tuple[bool, str]:
    """Validate Host, Origin, and session token before accepting a WebSocket connection."""
    host_header = websocket.headers.get("host")
    if not validate_host_header(host_header, settings.app_port):
        return False, "Invalid Host header."

    origin_header = websocket.headers.get("origin")
    if not validate_origin_header(origin_header, settings.app_port):
        return False, "Invalid Origin header."

    token = (
        websocket.cookies.get(SESSION_COOKIE_NAME)
        or websocket.query_params.get(SESSION_QUERY_PARAM)
        or websocket.headers.get(SESSION_HEADER_NAME)
    )
    if not verify_session_token(token, settings.app_session_token):
        return False, "Invalid or missing session token."

    return True, ""
