"""Regression tests covering every P0/P1/P2 finding from deploy_audit_report.md."""

from __future__ import annotations

import asyncio
import json
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import AppSettings
from app.core.constants import (
    NGINX_CONFD_DIR,
    SESSION_HEADER_NAME,
    STACK_CUSTOM,
    STACK_NEXTJS,
    STACK_PYTHON_DJANGO,
    STACK_PYTHON_FASTAPI,
    STACK_PYTHON_FLASK,
    STACK_STATIC,
    STACK_VITE_SPA,
)
from app.core.security import parse_env_secrets, validate_domain
from app.infra.docker_ops import deploy_docker_compose, deploy_dockerfile, rollback_docker_compose
from app.infra.git_ops import clone_git_release
from app.infra.known_hosts import KnownHostsManager
from app.infra.native_ops import (
    link_shared_items,
    prune_old_releases,
    rollback_native_release,
    start_native_service,
)
from app.infra.os_adapters.debian_ubuntu import DebianUbuntuAdapter
from app.infra.os_adapters.rhel import RhelAdapter
from app.infra.proxy_ops import configure_nginx_site
from app.infra.ssh_client import CommandResult, RemoteCommandError
from app.infra.vps_inspector import _parse_ufw
from app.main import create_app
from app.models.connection import VPSConfig
from app.models.job import DeployRequest
from app.models.phase3 import HostProfileSaveRequest, MonorepoComposeRequest
from app.models.project import DeployConfig
from app.services.deploy_service import DeployService, _build_release_id
from app.services.dry_run import build_dry_run_preview
from app.services.monorepo import generate_monorepo_compose, scan_monorepo
from app.services.packager import create_project_archive
from app.services.profile_service import ProfileService
from app.services.template_gen import (
    generate_compose_yaml,
    generate_dockerfile,
    generate_systemd_unit,
    nginx_snippet_path,
)


@dataclass
class RecordingSSH:
    responses: dict[str, CommandResult] = field(default_factory=dict)
    fail_on: str | None = None
    commands: list[str] = field(default_factory=list)
    uploads: dict[str, bytes] = field(default_factory=dict)

    async def run_command(self, command: str, **kwargs: object) -> CommandResult:
        self.commands.append(command)
        if self.fail_on and self.fail_on in command:
            if kwargs.get("check"):
                raise RemoteCommandError(1, f"failed on {self.fail_on}")
            return CommandResult(1, "", f"failed on {self.fail_on}")
        for key, res in self.responses.items():
            if key in command:
                return res
        return CommandResult(0, "", "")

    async def upload_bytes(self, content: bytes, remote_path: str, mode: int = 0o644) -> None:
        self.uploads[remote_path] = content


def test_release_id_is_unique_within_same_second() -> None:
    ids = {_build_release_id() for _ in range(50)}
    assert len(ids) == 50


def test_parse_env_secrets_skips_ordinary_config_keeps_secrets() -> None:
    env_text = (
        "PORT=8000\n"
        "APP_ENV=production\n"
        "DEBUG=true\n"
        "DB_PASSWORD=super-secret-db-pass\n"
        "API_TOKEN=tok_123456789\n"
        "CUSTOM_SECRET=xyz_secret_999\n"
    )
    secrets = parse_env_secrets(env_text)
    assert "8000" not in secrets
    assert "production" not in secrets
    assert "true" not in secrets
    assert "super-secret-db-pass" in secrets
    assert "tok_123456789" in secrets
    assert "xyz_secret_999" in secrets


def test_firewalld_parser_does_not_confuse_https_with_http() -> None:
    status = _parse_ufw("running\ndhcpv6-client ssh https\n443/tcp")
    assert status.installed is True
    assert status.active is True
    assert status.allows_80 is False
    assert status.allows_443 is True

    ssh_only = _parse_ufw("running\ndhcpv6-client ssh\n")
    assert ssh_only.active is True
    assert ssh_only.allows_80 is False
    assert ssh_only.allows_443 is False


def test_generated_dockerfiles_fix_loopback_pyproject_custom_and_pnpm() -> None:
    fastapi_df = generate_dockerfile(
        STACK_PYTHON_FASTAPI, 8000, "", ".venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000"
    )
    assert "127.0.0.1" not in fastapi_df
    assert "0.0.0.0" in fastapi_df

    django_df = generate_dockerfile(
        STACK_PYTHON_DJANGO,
        8000,
        ".venv/bin/python manage.py collectstatic --noinput",
        ".venv/bin/gunicorn config.wsgi:application --bind 127.0.0.1:8000",
    )
    assert "127.0.0.1" not in django_df
    assert django_df.find("USER appuser") < django_df.find("RUN python manage.py collectstatic")

    flask_df = generate_dockerfile(
        STACK_PYTHON_FLASK, 5000, "", ".venv/bin/gunicorn app:app --bind 127.0.0.1:5000"
    )
    assert "0.0.0.0:5000" in flask_df

    pyproject_df = generate_dockerfile(
        STACK_PYTHON_FASTAPI, 8000, "", "", has_requirements_txt=False
    )
    assert "COPY requirements.txt" not in pyproject_df
    assert "pip install --no-cache-dir --prefix=/install ." in pyproject_df

    custom_df = generate_dockerfile(STACK_CUSTOM, 8000, "", "")
    cmd_line = [ln for ln in custom_df.splitlines() if ln.startswith("CMD ")][0]
    parsed_cmd = json.loads(cmd_line[4:])
    assert parsed_cmd[0:2] == ["sh", "-c"]

    next_pnpm_df = generate_dockerfile(STACK_NEXTJS, 3000, "pnpm build", "pnpm start", package_manager="pnpm")
    assert "pnpm install" in next_pnpm_df
    assert "npm ci" not in next_pnpm_df


def test_compose_yaml_omits_fixed_container_name_and_optional_env_file() -> None:
    cp_static = generate_compose_yaml("site", 8080, [], vps_shared_dir="../../shared", container_port=80)
    assert "container_name:" not in cp_static
    assert "env_file:" not in cp_static
    assert '"127.0.0.1:8080:80"' in cp_static


def test_systemd_unit_escapes_percent_and_strips_newlines() -> None:
    unit = generate_systemd_unit(
        "app", "/srv/apps/a/current", "echo 100% done\nUser=root", "ubuntu", "/srv/apps/a/shared/.env"
    )
    assert "100%%" in unit
    assert "\nUser=root'" not in unit


def test_nginx_snippet_path_handles_long_domain() -> None:
    long_domain = validate_domain(("a" * 30) + "." + ("b" * 30) + ".example.com")
    snip = nginx_snippet_path(long_domain)
    assert snip.startswith("/etc/nginx/snippets/autodeploy-")
    assert snip.endswith(".conf")


async def test_rhel_nginx_uses_confd_and_restores_backup_on_test_failure() -> None:
    ssh = RecordingSSH(
        responses={"command -v nginx": CommandResult(0, "OK", "")},
        fail_on="nginx -t",
    )
    with pytest.raises(RemoteCommandError):
        await configure_nginx_site(ssh, RhelAdapter(), "app.example.com", 8000)  # type: ignore[arg-type]
    assert any(NGINX_CONFD_DIR in cmd for cmd in ssh.commands)
    assert not any("sites-enabled" in cmd for cmd in ssh.commands)
    # Backup restore and temp cleanup must both execute.
    assert any(".autodeploy.bak" in cmd and "mv -f" in cmd for cmd in ssh.commands)
    assert any("rm -f /tmp/autodeploy-snip-" in cmd for cmd in ssh.commands)


async def test_docker_compose_uses_stable_project_and_supports_rollback() -> None:
    ssh = RecordingSSH(responses={"[ -f ": CommandResult(0, "compose.yaml", "")})
    await deploy_docker_compose(
        ssh,  # type: ignore[arg-type]
        "/srv/apps/myapp/releases/r1",
        "compose.yaml",
        "/srv/apps/myapp/shared/.env",
        project_name="my-api",
    )
    assert "-p my-api " in ssh.commands[-1]

    await rollback_docker_compose(
        ssh,  # type: ignore[arg-type]
        "/srv/apps/myapp",
        "my-api",
        "20261231_100001_abcdef",
        env_file="/srv/apps/myapp/shared/.env",
    )
    assert any("-p my-api " in cmd and "20261231_100001_abcdef" in cmd for cmd in ssh.commands)
    assert any("mv -Tf" in cmd for cmd in ssh.commands)


async def test_dockerfile_mounts_shared_items() -> None:
    ssh = RecordingSSH()
    await deploy_dockerfile(
        ssh,  # type: ignore[arg-type]
        "/srv/apps/myapp/releases/r1",
        "api",
        8000,
        "/srv/apps/myapp/shared/.env",
        shared_items=[".env", "data", "media"],
        shared_dir="/srv/apps/myapp/shared",
    )
    cmd = ssh.commands[-1]
    assert "-v /srv/apps/myapp/shared/data:/app/data" in cmd
    assert "-v /srv/apps/myapp/shared/media:/app/media" in cmd
    assert "/app/.env" not in cmd


async def test_native_start_systemd_and_pidfile_and_seed_copy_and_prune() -> None:
    ssh_sys = RecordingSSH(responses={"systemctl": CommandResult(0, "YES", "")})
    mode = await start_native_service(
        ssh_sys,  # type: ignore[arg-type]
        vps_path="/srv/apps/a",
        vps_user="ubuntu",
        service_name="api",
        start_command="uvicorn app.main:app --port 8000",
        shared_dir="/srv/apps/a/shared",
        shared_env_path="/srv/apps/a/shared/.env",
        current_link="/srv/apps/a/current",
        can_use_systemd=True,
    )
    assert mode == "systemd"
    assert any("systemctl restart autodeploy-api.service" in c for c in ssh_sys.commands)

    ssh_pid = RecordingSSH(responses={"systemctl": CommandResult(0, "NO", "")})
    mode_pid = await start_native_service(
        ssh_pid,  # type: ignore[arg-type]
        vps_path="/srv/apps/a",
        vps_user="ubuntu",
        service_name="api",
        start_command="uvicorn app.main:app --port 8000",
        shared_dir="/srv/apps/a/shared",
        shared_env_path="/srv/apps/a/shared/.env",
        current_link="/srv/apps/a/current",
        can_use_systemd=False,
    )
    assert mode_pid == "pidfile"
    assert any("setsid bash -lc" in c and "shared/.env" in c for c in ssh_pid.commands)

    ssh_rb = RecordingSSH(
        responses={
            "-d /srv/apps/a/releases/": CommandResult(0, "OK", ""),
            "[ -f /etc/systemd/system/autodeploy-api.service ]": CommandResult(0, "YES", ""),
        }
    )
    await rollback_native_release(
        ssh_rb,  # type: ignore[arg-type]
        "/srv/apps/a",
        "20261231_100001_aaaaaa",
        service_name="api",
    )
    assert any("systemctl restart autodeploy-api.service" in c for c in ssh_rb.commands)

    ssh_link = RecordingSSH()
    await link_shared_items(
        ssh_link,  # type: ignore[arg-type]
        "/srv/apps/a",
        "/srv/apps/a/releases/r1",
        "/srv/apps/a/shared",
        [".env", "data"],
    )
    assert "cp -rn" in ssh_link.commands[0]

    ssh_prune = RecordingSSH(
        responses={
            "__CUR__=": CommandResult(
                0,
                "__CUR__=/srv/apps/a/releases/r3\nr3\nr2\nr1\nold backup (copy)\n",
                "",
            )
        }
    )
    removed = await prune_old_releases(ssh_prune, "/srv/apps/a", max_keep=1)  # type: ignore[arg-type]
    assert removed == ["r2", "r1"]


async def test_git_clone_uses_batch_mode_and_hints_noexec() -> None:
    ssh = RecordingSSH(
        responses={"command -v git": CommandResult(0, "OK", "")},
        fail_on="git clone",
    )
    ssh.responses["git clone"] = CommandResult(128, "", "Permission denied")
    with patch.object(
        ssh,
        "run_command",
        side_effect=[
            CommandResult(0, "OK", ""),
            RemoteCommandError(128, "cannot run /tmp/.autodeploy-askpass.sh: Permission denied"),
            CommandResult(0, "", ""),
        ],
    ):
        with pytest.raises(RemoteCommandError) as exc_info:
            await clone_git_release(
                ssh,  # type: ignore[arg-type]
                DebianUbuntuAdapter(),
                "https://github.com/user/repo.git",
                "main",
                "/srv/apps/a/releases/r1",
                git_token="ghp_secretToken123456",
            )
        assert "noexec" in str(exc_info.value)


def test_dry_run_matches_dockerfile_vite_docker_and_redirect() -> None:
    vps = VPSConfig(
        vps_host="203.0.113.10",
        vps_user="ubuntu",
        vps_path="/srv/apps/myapp",
        ssh_key_path="id_ed25519",
    )
    req_df = DeployRequest(
        vps=vps,
        deploy=DeployConfig(
            local_path="C:/app",
            deploy_mode="docker",
            stack_id="dockerfile",
            service_name="api",
            app_port=8000,
        ),
    )
    prev_df = build_dry_run_preview(req_df)
    assert any("docker build -t" in c for c in prev_df.commands)
    assert not any("docker compose" in c for c in prev_df.commands)

    req_vite = DeployRequest(
        vps=vps,
        deploy=DeployConfig(
            local_path="C:/spa",
            deploy_mode="native",
            stack_id=STACK_VITE_SPA,
            app_port=80,
            local_build_enabled=True,
            nginx_enabled=True,
            domain="spa.example.com",
            ssl_enabled=True,
            ssl_email="ops@example.com",
        ),
    )
    prev_vite = build_dry_run_preview(req_vite)
    assert not any("curl -fsS" in c for c in prev_vite.commands)
    assert any("--redirect" in c for c in prev_vite.commands)
    snip_body = next(v for k, v in prev_vite.generated_templates.items() if "snippets" in k)
    assert "root /srv/apps/myapp/current;" in snip_body


def test_packager_keeps_env_example_and_supports_negation(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    src.mkdir()
    (src / ".env").write_text("SECRET=1", encoding="utf-8")
    (src / ".env.example").write_text("SECRET=", encoding="utf-8")
    (src / "assets").mkdir()
    (src / "assets" / "guide.zip").write_bytes(b"PK")
    (src / ".deployignore").write_text("!assets/guide.zip\n", encoding="utf-8")
    arc = tmp_path / "out.tar.gz"
    create_project_archive(str(src), arc)
    with tarfile.open(arc, "r:gz") as tar:
        names = set(tar.getnames())
    assert ".env" not in names
    assert ".env.example" in names
    assert "assets/guide.zip" in names


def test_profile_preserves_has_saved_secrets_flag(tmp_path: Path) -> None:
    class MemKR:
        def __init__(self) -> None:
            self.data: dict[tuple[str, str], str] = {}
        def get_password(self, s: str, u: str) -> str | None:
            return self.data.get((s, u))
        def set_password(self, s: str, u: str, p: str) -> None:
            self.data[(s, u)] = p
        def delete_password(self, s: str, u: str) -> None:
            self.data.pop((s, u), None)

    ps = ProfileService(tmp_path / "profiles.json", keyring_backend=MemKR())
    p1 = ps.save_profile(
        HostProfileSaveRequest(
            name="prod",
            vps_host="203.0.113.10",
            vps_user="ubuntu",
            vps_path="/srv/apps/a",
            sudo_password="secret",
        )
    )
    p2 = ps.save_profile(
        HostProfileSaveRequest(
            profile_id=p1.profile_id,
            name="prod-2",
            vps_host="203.0.113.10",
            vps_user="ubuntu",
            vps_path="/srv/apps/a",
        )
    )
    assert p2.has_saved_secrets is True


def test_deploy_start_returns_400_on_invalid_deploy_options(tmp_path: Path) -> None:
    app = create_app()
    settings = AppSettings(
        _env_file=None,
        app_host="127.0.0.1",
        app_port=8765,
        app_session_token="tok-audit",
        known_hosts_path=str(tmp_path / "known_hosts"),
    )
    app.state.settings = settings
    app.state.known_hosts = KnownHostsManager(tmp_path / "known_hosts")
    app.state.deploy_service = DeployService(settings, app.state.known_hosts)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    hdr = {SESSION_HEADER_NAME: "tok-audit"}
    base_vps = {
        "vps_host": "203.0.113.10",
        "vps_user": "ubuntu",
        "vps_path": "/srv/apps/a",
        "ssh_key_path": "id_ed25519",
    }
    resp_missing_domain = client.post(
        "/api/deploy/start",
        headers=hdr,
        json={"vps": base_vps, "deploy": {"stack_id": STACK_STATIC, "local_path": "C:/x", "nginx_enabled": True}},
    )
    assert resp_missing_domain.status_code == 400

    resp_port_80 = client.post(
        "/api/deploy/start",
        headers=hdr,
        json={
            "vps": base_vps,
            "deploy": {
                "stack_id": STACK_STATIC,
                "deploy_mode": "docker",
                "local_path": "C:/x",
                "app_port": 80,
                "nginx_enabled": True,
                "domain": "app.example.com",
            },
        },
    )
    assert resp_port_80.status_code == 400


def test_monorepo_compose_uses_parent_shared_env_and_port_8080(tmp_path: Path) -> None:
    fe = tmp_path / "frontend"
    fe.mkdir()
    (fe / "package.json").write_text(
        json.dumps({"devDependencies": {"vite": "5"}, "scripts": {"build": "vite build"}}),
        encoding="utf-8",
    )
    (fe / "vite.config.ts").write_text("", encoding="utf-8")
    be = tmp_path / "backend"
    be.mkdir()
    (be / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    scan = scan_monorepo(str(tmp_path))
    mono = generate_monorepo_compose(
        MonorepoComposeRequest(services=scan.services, bind_loopback=True)
    )
    assert "../../shared/.env" in mono.compose_yaml
    assert '"127.0.0.1:8080:80"' in mono.compose_yaml
    assert "container_name:" not in mono.compose_yaml
    assert "127.0.0.1" not in mono.dockerfiles["backend/Dockerfile"]


def test_parse_env_secrets_skips_short_env_names_and_metadata_keys() -> None:
    env_text = (
        "NODE_ENV=prod\n"
        "APP_NAME=myapp\n"
        "LOG_LEVEL=debug\n"
        "BASE_URL=https://example.com\n"
        "APP_SECRET_KEY=real-secret-999\n"
    )
    secrets = parse_env_secrets(env_text)
    assert "prod" not in secrets
    assert "myapp" not in secrets
    assert "https://example.com" not in secrets
    assert "real-secret-999" in secrets


async def test_native_start_sets_mode_before_failure_and_uses_safe_setsid_and_chmod() -> None:
    seen_modes: list[str] = []
    ssh_fail = RecordingSSH(
        responses={"systemctl": CommandResult(0, "YES", "")},
        fail_on="systemctl is-active",
    )
    with pytest.raises(RemoteCommandError):
        await start_native_service(
            ssh_fail,  # type: ignore[arg-type]
            vps_path="/srv/apps/a",
            vps_user="ubuntu",
            service_name="api",
            start_command="uvicorn app.main:app --port 8000",
            shared_dir="/srv/apps/a/shared",
            shared_env_path="/srv/apps/a/shared/.env",
            current_link="/srv/apps/a/current",
            can_use_systemd=True,
            on_mode_selected=seen_modes.append,
        )
    assert seen_modes == ["systemd"]

    ssh_pid = RecordingSSH(responses={"systemctl": CommandResult(0, "NO", "")})
    await start_native_service(
        ssh_pid,  # type: ignore[arg-type]
        vps_path="/srv/apps/a",
        vps_user="ubuntu",
        service_name="api",
        start_command="uvicorn app.main:app --port 8000",
        shared_dir="/srv/apps/a/shared",
        shared_env_path="/srv/apps/a/shared/.env",
        current_link="/srv/apps/a/current",
        can_use_systemd=False,
    )
    launch_cmd = next(c for c in ssh_pid.commands if "setsid" in c)
    assert "{ setsid bash -lc" in launch_cmd
    assert " && setsid " not in launch_cmd
    assert "NEW_PID=$!; }" in launch_cmd

    ssh_link = RecordingSSH()
    await link_shared_items(
        ssh_link,  # type: ignore[arg-type]
        "/srv/apps/a",
        "/srv/apps/a/releases/r1",
        "/srv/apps/a/shared",
        [".env"],
    )
    assert "chmod 600" in ssh_link.commands[0]


async def test_prune_filters_invalid_dirs_before_max_keep() -> None:
    ssh = RecordingSSH(
        responses={
            "__CUR__=": CommandResult(
                0,
                "__CUR__=/srv/apps/a/releases/20261231_100003_aaaaaa\n"
                "zzz backup (copy)\n20261231_100003_aaaaaa\n20261231_100002_bbbbbb\n20261231_100001_cccccc\n",
                "",
            )
        }
    )
    removed = await prune_old_releases(ssh, "/srv/apps/a", max_keep=2)  # type: ignore[arg-type]
    assert removed == ["20261231_100001_cccccc"]


async def test_nginx_restores_backup_on_cancelled_error() -> None:
    class CancelOnTestSSH:
        def __init__(self) -> None:
            self.commands: list[str] = []

        async def run_command(self, cmd: str, **_kw: object) -> CommandResult:
            self.commands.append(cmd)
            if "command -v nginx" in cmd:
                return CommandResult(0, "OK", "")
            if "nginx -t" in cmd:
                raise asyncio.CancelledError("cancelled")
            return CommandResult(0, "", "")

        async def upload_bytes(self, *_a: object, **_kw: object) -> None:
            pass

    ssh = CancelOnTestSSH()
    with pytest.raises(asyncio.CancelledError):
        await configure_nginx_site(ssh, DebianUbuntuAdapter(), "app.example.com", 8000)  # type: ignore[arg-type]
    assert any("mv -f" in c and ".autodeploy.bak" in c for c in ssh.commands)


def test_preview_templates_rejects_protected_vps_path(tmp_path: Path) -> None:
    app = create_app()
    settings = AppSettings(
        _env_file=None,
        app_host="127.0.0.1",
        app_port=8765,
        app_session_token="tok-prev",
        known_hosts_path=str(tmp_path / "known_hosts"),
    )
    app.state.settings = settings
    app.state.known_hosts = KnownHostsManager(tmp_path / "known_hosts")
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    resp = client.post(
        "/api/ops/preview-templates",
        headers={SESSION_HEADER_NAME: "tok-prev"},
        json={"stack_id": "python_fastapi", "vps_path": "/etc", "vps_user": "ubuntu"},
    )
    assert resp.status_code == 422


def test_ssh_client_tracks_active_use_pty_flag() -> None:
    from app.infra.ssh_client import AsyncSSHClient

    vps = VPSConfig(
        vps_host="203.0.113.10",
        vps_user="ubuntu",
        vps_path="/srv/apps/a",
        ssh_key_path="id_ed25519",
    )
    client = AsyncSSHClient(vps, KnownHostsManager(Path("data/known_hosts")))
    assert client._active_use_pty is False


def test_dockerfile_split_build_and_run_helpers() -> None:
    from app.infra.docker_ops import build_dockerfile_image, run_dockerfile_container

    ssh = RecordingSSH()
    asyncio.run(build_dockerfile_image(ssh, "/srv/apps/a/releases/r1", "api"))  # type: ignore[arg-type]
    assert "docker build -t api:latest ." in ssh.commands[-1]
    assert "docker run" not in ssh.commands[-1]
    asyncio.run(
        run_dockerfile_container(
            ssh,  # type: ignore[arg-type]
            "api",
            8000,
            "/srv/apps/a/shared/.env",
            shared_items=[".env", "data"],
            shared_dir="/srv/apps/a/shared",
        )
    )
    assert "docker run -d" in ssh.commands[-1]
    assert "-v /srv/apps/a/shared/data:/app/data" in ssh.commands[-1]


async def test_ensure_vps_path_writable_and_systemd_backup_restore() -> None:
    from app.infra.native_ops import (
        ensure_vps_path_writable,
        finalize_systemd_unit_backup,
        restore_systemd_unit_backup,
    )

    ssh_need = RecordingSSH(responses={"[ -d ": CommandResult(0, "NEED", "")})
    await ensure_vps_path_writable(ssh_need, "/srv/apps/myapp", "ubuntu", can_use_sudo=True)  # type: ignore[arg-type]
    assert any("install -d -m 0755 -o ubuntu -g ubuntu /srv/apps/myapp" in c for c in ssh_need.commands)

    ssh_bak = RecordingSSH(responses={".autodeploy.bak": CommandResult(0, "HAS_BAK", "")})
    restored = await restore_systemd_unit_backup(ssh_bak, "api")  # type: ignore[arg-type]
    assert restored is True
    assert any("systemctl daemon-reload && systemctl restart autodeploy-api.service" in c for c in ssh_bak.commands)

    ssh_fin = RecordingSSH()
    await finalize_systemd_unit_backup(ssh_fin, "api")  # type: ignore[arg-type]
    assert any("rm -f /etc/systemd/system/autodeploy-api.service.autodeploy.bak" in c for c in ssh_fin.commands)
