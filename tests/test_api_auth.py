"""API auth guard tests covering session token, Host, Origin, and WebSocket CSWSH."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.core.config import AppSettings
from app.core.constants import SESSION_COOKIE_NAME, SESSION_HEADER_NAME
from app.infra.known_hosts import KnownHostsManager
from app.main import create_app
from app.services.deploy_service import DeployService


def _build_test_client(tmp_path: Path, token: str = "test-session-token-1234") -> TestClient:
    app = create_app()
    settings = AppSettings(
        app_host="127.0.0.1",
        app_port=8765,
        app_session_token=token,
        known_hosts_path=str(tmp_path / "known_hosts"),
    )
    app.state.settings = settings
    app.state.known_hosts = KnownHostsManager(tmp_path / "known_hosts")
    app.state.deploy_service = DeployService(settings, app.state.known_hosts)
    return TestClient(app, base_url="http://127.0.0.1:8765")


def test_index_requires_token_and_sets_httponly_cookie(tmp_path: Path) -> None:
    client = _build_test_client(tmp_path)
    assert client.get("/").status_code == 401
    resp = client.get("/?token=test-session-token-1234")
    assert resp.status_code == 200
    assert SESSION_COOKIE_NAME in resp.cookies


def test_api_rejects_bad_token_host_and_origin(tmp_path: Path) -> None:
    client = _build_test_client(tmp_path)
    assert client.get("/api/vps/defaults").status_code == 401
    assert (
        client.get(
            "/api/vps/defaults",
            headers={SESSION_HEADER_NAME: "wrong-token"},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/vps/defaults",
            headers={
                SESSION_HEADER_NAME: "test-session-token-1234",
                "Host": "evil.example.com:8765",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/project/scan",
            json={"local_path": str(tmp_path)},
            headers={
                SESSION_HEADER_NAME: "test-session-token-1234",
                "Origin": "https://attacker.example.com",
            },
        ).status_code
        == 403
    )


def test_scan_endpoint_with_valid_token_and_origin(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<h1>Hi</h1>", encoding="utf-8")
    client = _build_test_client(tmp_path)
    resp = client.post(
        "/api/project/scan",
        json={"local_path": str(tmp_path)},
        headers={
            SESSION_HEADER_NAME: "test-session-token-1234",
            "Origin": "http://127.0.0.1:8765",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["stack_id"] == "static"


def test_websocket_rejects_invalid_origin(tmp_path: Path) -> None:
    client = _build_test_client(tmp_path)
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            "/ws/logs/nonexistent?token=test-session-token-1234",
            headers={"Origin": "https://evil.example.com"},
        ):
            pass
