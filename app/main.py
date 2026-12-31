"""FastAPI application entrypoint for Auto Deploy local Web UI."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes_deploy import router as deploy_router
from app.api.routes_history import router as history_router
from app.api.routes_ops import router as ops_router
from app.api.routes_profiles import router as profiles_router
from app.api.routes_project import router as project_router
from app.api.routes_vps import router as vps_router
from app.api.ws_logs import router as ws_router
from app.core.config import get_settings
from app.core.constants import (
    SESSION_COOKIE_NAME,
    SESSION_QUERY_PARAM,
)
from app.core.logger import configure_logging, get_logger
from app.core.security import validate_host_header, verify_session_token
from app.infra.known_hosts import KnownHostsManager
from app.services.deploy_service import DeployService
from app.services.history_service import HistoryService
from app.services.profile_service import ProfileService

STATIC_DIR: Path = Path(__file__).resolve().parent / "static"
logger = get_logger(__name__)


def create_app() -> FastAPI:
    """Create and configure the FastAPI instance."""
    settings = get_settings()
    configure_logging(settings.log_level)

    app = FastAPI(
        title="Auto Deploy VPS (Local UI)",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
    )

    known_hosts = KnownHostsManager(settings.resolved_known_hosts_path())
    profile_service = ProfileService(settings.resolved_profiles_path())
    history_service = HistoryService(settings.resolved_history_path())
    app.state.settings = settings
    app.state.known_hosts = known_hosts
    app.state.profile_service = profile_service
    app.state.history_service = history_service
    app.state.deploy_service = DeployService(settings, known_hosts, history_service=history_service)

    @app.middleware("http")
    async def loopback_host_guard(request: Request, call_next: object) -> Response:
        # Block DNS rebinding attempts against all HTTP endpoints.
        active_settings = request.app.state.settings
        if not validate_host_header(request.headers.get("host"), active_settings.app_port):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Forbidden Host header."},
            )
        response: Response = await call_next(request)  # type: ignore[misc]
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error. Check local terminal logs."},
        )

    @app.get("/", include_in_schema=False)
    async def serve_index(request: Request) -> Response:
        active_settings = request.app.state.settings
        query_token = request.query_params.get(SESSION_QUERY_PARAM)
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        is_valid_query = verify_session_token(query_token, active_settings.app_session_token)
        is_valid_cookie = verify_session_token(cookie_token, active_settings.app_session_token)

        if not is_valid_query and not is_valid_cookie:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={
                    "detail": (
                        "Missing or invalid session token. "
                        "Open the URL printed by scripts/start.bat (including ?token=...)."
                    )
                },
            )

        index_file = STATIC_DIR / "index.html"
        response = FileResponse(index_file)
        if is_valid_query:
            response.set_cookie(
                key=SESSION_COOKIE_NAME,
                value=active_settings.app_session_token,
                httponly=True,
                samesite="strict",
                secure=False,
                path="/",
            )
        return response

    @app.get("/api/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(vps_router)
    app.include_router(profiles_router)
    app.include_router(history_router)
    app.include_router(project_router)
    app.include_router(deploy_router)
    app.include_router(ops_router)
    app.include_router(ws_router)
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app


app = create_app()
