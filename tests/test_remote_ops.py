"""Unit tests for Phase 2 remote ops using a fake AsyncSSHClient."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from app.infra.docker_ops import install_docker_if_missing
from app.infra.git_ops import clone_git_release
from app.infra.native_ops import prune_old_releases, rollback_native_release
from app.infra.os_adapters.debian_ubuntu import DebianUbuntuAdapter
from app.infra.proxy_ops import configure_nginx_site, is_certbot_managed
from app.infra.ssh_client import CommandResult, RemoteCommandError


@dataclass
class FakeSSH:
    responses: dict[str, CommandResult] = field(default_factory=dict)
    fail_on_substring: str | None = None
    commands: list[str] = field(default_factory=list)
    uploads: dict[str, bytes] = field(default_factory=dict)

    async def run_command(self, command: str, **kwargs: object) -> CommandResult:
        self.commands.append(command)
        if self.fail_on_substring and self.fail_on_substring in command:
            if kwargs.get("check"):
                raise RemoteCommandError(128, "simulated clone failure")
            return CommandResult(exit_status=128, stdout="", stderr="simulated failure")
        for key, res in self.responses.items():
            if key in command:
                return res
        return CommandResult(exit_status=0, stdout="", stderr="")

    async def upload_bytes(self, content: bytes, remote_path: str, mode: int = 0o644) -> None:
        self.uploads[remote_path] = content


def test_is_certbot_managed_detection() -> None:
    assert is_certbot_managed("ssl_certificate /etc/letsencrypt/live/a/fullchain.pem;") is True
    assert is_certbot_managed("listen 443 ssl; # managed by Certbot") is True
    assert is_certbot_managed("listen 80; server_name app.example.com;") is False


async def test_configure_nginx_preserves_certbot_ssl_block() -> None:
    existing_ssl = (
        "server {\n"
        "    listen 443 ssl; # managed by Certbot\n"
        "    ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;\n"
        "    include /etc/nginx/snippets/autodeploy-app.example.com.conf;\n"
        "}\n"
    )
    ssh = FakeSSH(
        responses={
            "command -v nginx": CommandResult(0, "OK", ""),
            "cat /etc/nginx/sites-available/app.example.com": CommandResult(0, existing_ssl, ""),
        }
    )
    preserved = await configure_nginx_site(
        ssh,  # type: ignore[arg-type]
        DebianUbuntuAdapter(),
        "app.example.com",
        8000,
    )
    assert preserved is True
    # Only the snippet should be uploaded — sites-available must NOT be overwritten.
    assert any("autodeploy-snip-" in path for path in ssh.uploads)
    assert not any("autodeploy-site-" in path for path in ssh.uploads)
    assert any("nginx -t && systemctl reload nginx" in cmd for cmd in ssh.commands)


async def test_install_docker_if_missing_signals_reconnect() -> None:
    ssh_present = FakeSSH(
        responses={"command -v docker": CommandResult(0, "OK", "")}
    )
    installed_1 = await install_docker_if_missing(
        ssh_present,  # type: ignore[arg-type]
        DebianUbuntuAdapter(),
        "ubuntu",
    )
    assert installed_1 is False

    ssh_missing = FakeSSH(
        responses={"command -v docker": CommandResult(0, "MISSING", "")}
    )
    installed_2 = await install_docker_if_missing(
        ssh_missing,  # type: ignore[arg-type]
        DebianUbuntuAdapter(),
        "ubuntu",
    )
    assert installed_2 is True
    assert any("usermod -aG docker ubuntu" in cmd for cmd in ssh_missing.commands)


async def test_clone_git_release_wipes_temp_token_even_on_failure() -> None:
    ssh = FakeSSH(
        responses={"command -v git": CommandResult(0, "OK", "")},
        fail_on_substring="git clone",
    )
    with pytest.raises(RemoteCommandError):
        await clone_git_release(
            ssh,  # type: ignore[arg-type]
            DebianUbuntuAdapter(),
            "https://github.com/user/private.git",
            "main",
            "/var/www/app/releases/r1",
            git_token="ghp_secretTokenNotInCmd",
        )
    clone_cmds = [c for c in ssh.commands if "git clone" in c]
    assert clone_cmds and "ghp_secretTokenNotInCmd" not in clone_cmds[0]
    assert "GIT_ASKPASS=" in clone_cmds[0]
    # Cleanup rm -f MUST always run in finally
    assert ssh.commands[-1].startswith("rm -f ")


async def test_prune_old_releases_protects_current_even_if_older() -> None:
    ssh = FakeSSH(
        responses={
            "__CUR__=": CommandResult(
                0,
                "__CUR__=/var/www/app/releases/r1\nr5\nr4\nr3\nr2\nr1\n",
                "",
            )
        }
    )
    removed = await prune_old_releases(ssh, "/var/www/app", max_keep=2)  # type: ignore[arg-type]
    # Keep newest 2 (r5, r4) AND current (r1). Only r3 and r2 may be pruned.
    assert removed == ["r3", "r2"]
    assert not any("r1" in c and c.startswith("rm -rf") for c in ssh.commands)


async def test_rollback_native_release_checks_existence() -> None:
    ssh_missing = FakeSSH(responses={"-d ": CommandResult(0, "MISSING", "")})
    with pytest.raises(FileNotFoundError):
        await rollback_native_release(
            ssh_missing,  # type: ignore[arg-type]
            "/var/www/app",
            "20260101_000000",
        )

    ssh_ok = FakeSSH(responses={"-d ": CommandResult(0, "OK", "")})
    target = await rollback_native_release(
        ssh_ok,  # type: ignore[arg-type]
        "/var/www/app",
        "20260101_000000",
    )
    assert target == "/var/www/app/releases/20260101_000000"
    assert any("mv -Tf" in c for c in ssh_ok.commands)
