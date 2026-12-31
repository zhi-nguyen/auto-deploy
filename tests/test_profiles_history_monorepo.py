"""Unit tests for Phase 3: profiles (keyring), deploy history, monorepo, RHEL adapter, API."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import AppSettings
from app.core.constants import OS_FAMILY_DEBIAN, OS_FAMILY_RHEL, SESSION_HEADER_NAME
from app.infra.known_hosts import KnownHostsManager
from app.infra.os_adapters.debian_ubuntu import resolve_os_adapter
from app.infra.os_adapters.rhel import RhelAdapter
from app.main import create_app
from app.models.job import DeployJobState, LogEvent
from app.models.phase3 import HostProfileSaveRequest, MonorepoComposeRequest
from app.services.deploy_service import DeployService
from app.services.history_service import HistoryService
from app.services.monorepo import generate_monorepo_compose, scan_monorepo
from app.services.profile_service import ProfileService


class InMemoryKeyring:
    """Deterministic fake keyring backend for verifying secrets never touch disk."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self.store.pop((service, username), None)


def test_profile_service_stores_secrets_only_in_keyring(tmp_path: Path) -> None:
    profiles_file = tmp_path / "profiles.json"
    fake_keyring = InMemoryKeyring()
    service = ProfileService(profiles_file, keyring_backend=fake_keyring)

    saved = service.save_profile(
        HostProfileSaveRequest(
            name="prod-vps",
            vps_host="203.0.113.10",
            vps_user="ubuntu",
            vps_path="/var/www/prod",
            ssh_key_path="id_ed25519",
            ssh_passphrase="key-passphrase-secret",
            sudo_password="sudo-secret-password",
            git_token="ghp_secretTokenValue",
        )
    )
    assert saved.has_saved_secrets is True

    # Ensure plaintext secrets NEVER exist inside profiles.json.
    raw_json = profiles_file.read_text(encoding="utf-8")
    assert "key-passphrase-secret" not in raw_json
    assert "sudo-secret-password" not in raw_json
    assert "ghp_secretTokenValue" not in raw_json

    loaded_secrets = service.get_profile_secrets(saved.profile_id)
    assert loaded_secrets.keyring_available is True
    assert loaded_secrets.ssh_passphrase == "key-passphrase-secret"
    assert loaded_secrets.sudo_password == "sudo-secret-password"
    assert loaded_secrets.git_token == "ghp_secretTokenValue"

    assert service.delete_profile(saved.profile_id) is True
    assert service.list_profiles() == []
    assert fake_keyring.store == {}


def test_history_service_records_caps_and_deletes(tmp_path: Path) -> None:
    history_file = tmp_path / "history.json"
    service = HistoryService(history_file, max_entries=2)

    for idx in range(3):
        state = DeployJobState(
            job_id=f"job-{idx}",
            status="SUCCESS",
            vps_host="203.0.113.10",
            vps_path="/var/www/app",
            release_id=f"r{idx}",
            created_at="2026-12-31T10:00:00+00:00",
            finished_at="2026-12-31T10:01:00+00:00",
        )
        logs = [
            LogEvent(
                job_id=f"job-{idx}",
                timestamp="2026-12-31T10:00:05+00:00",
                level="INFO",
                step="deploy",
                message=f"ok {idx}",
            )
        ]
        service.record_job(state, logs, stack_id="python_fastapi", service_name="api")

    summaries = service.list_history()
    assert [s.job_id for s in summaries] == ["job-2", "job-1"]
    detail = service.get_detail("job-2")
    assert detail is not None and detail.logs[0].message == "ok 2"
    assert service.delete_entry("job-2") is True
    assert [s.job_id for s in service.list_history()] == ["job-1"]


def test_monorepo_scan_and_compose_generation(tmp_path: Path) -> None:
    fe = tmp_path / "frontend"
    fe.mkdir()
    (fe / "package.json").write_text(
        json.dumps({"devDependencies": {"vite": "5.0.0"}, "scripts": {"build": "vite build"}}),
        encoding="utf-8",
    )
    (fe / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")

    be = tmp_path / "backend"
    be.mkdir()
    (be / "requirements.txt").write_text("fastapi\nasyncpg\nredis\ncelery\n", encoding="utf-8")

    scan = scan_monorepo(str(tmp_path))
    assert scan.is_monorepo is True
    assert len(scan.services) == 2
    assert "postgres" in scan.suggested_addons
    assert "redis" in scan.suggested_addons

    generated = generate_monorepo_compose(
        MonorepoComposeRequest(
            services=scan.services,
            include_postgres=True,
            include_redis=True,
            bind_loopback=True,
        )
    )
    assert '"127.0.0.1:8080:80"' in generated.compose_yaml
    assert '"127.0.0.1:8000:8000"' in generated.compose_yaml
    assert "../../shared/.env" in generated.compose_yaml
    assert "postgres:" in generated.compose_yaml
    assert "redis:" in generated.compose_yaml
    assert "app_net:" in generated.compose_yaml
    assert "frontend/Dockerfile" in generated.dockerfiles
    assert "backend/Dockerfile" in generated.dockerfiles


def test_rhel_and_debian_os_adapter_resolution() -> None:
    deb = resolve_os_adapter("ubuntu", "debian")
    assert deb is not None and deb.family == OS_FAMILY_DEBIAN

    for distro in ("almalinux", "rocky", "centos", "fedora", "rhel"):
        adapter = resolve_os_adapter(distro, "rhel fedora")
        assert adapter is not None and adapter.family == OS_FAMILY_RHEL

    rhel = RhelAdapter()
    docker_cmds = rhel.install_docker_commands("rocky")
    assert any("dnf config-manager" in c for c in docker_cmds)
    assert any("usermod -aG docker rocky" in c for c in docker_cmds)
    assert "firewall-cmd" in rhel.inspect_firewall_command()


def test_phase3_api_routes_auth_and_flow(tmp_path: Path) -> None:
    app = create_app()
    settings = AppSettings(
        app_host="127.0.0.1",
        app_port=8765,
        app_session_token="phase3-token-abc",
        known_hosts_path=str(tmp_path / "known_hosts"),
        profiles_path=str(tmp_path / "profiles.json"),
        history_path=str(tmp_path / "history.json"),
    )
    fake_keyring = InMemoryKeyring()
    app.state.settings = settings
    app.state.known_hosts = KnownHostsManager(tmp_path / "known_hosts")
    app.state.profile_service = ProfileService(tmp_path / "profiles.json", keyring_backend=fake_keyring)
    app.state.history_service = HistoryService(tmp_path / "history.json")
    app.state.deploy_service = DeployService(
        settings,
        app.state.known_hosts,
        history_service=app.state.history_service,
    )
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    headers = {SESSION_HEADER_NAME: "phase3-token-abc"}

    assert client.get("/api/profiles").status_code == 401
    assert client.get("/api/history").status_code == 401

    create_resp = client.post(
        "/api/profiles",
        headers=headers,
        json={
            "name": "staging",
            "vps_host": "203.0.113.20",
            "vps_user": "ubuntu",
            "vps_path": "/var/www/staging",
            "sudo_password": "secret-in-keyring-only",
        },
    )
    assert create_resp.status_code == 201
    profile_id = create_resp.json()["profile_id"]

    listed = client.get("/api/profiles", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert "secret-in-keyring-only" not in listed.text

    secrets = client.get(f"/api/profiles/{profile_id}/secrets", headers=headers)
    assert secrets.status_code == 200
    assert secrets.json()["sudo_password"] == "secret-in-keyring-only"

    assert client.get("/api/history", headers=headers).status_code == 200
