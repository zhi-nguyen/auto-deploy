"""Docker deploy operations for existing Compose and Dockerfile projects."""

from __future__ import annotations

import asyncio
import posixpath
from collections.abc import Callable

from app.core.constants import DOCKER_PREV_TAG_SUFFIX
from app.core.security import quote_arg, validate_service_name
from app.infra.os_adapters.base import OsAdapter
from app.infra.ssh_client import AsyncSSHClient


async def install_docker_if_missing(
    ssh: AsyncSSHClient,
    adapter: OsAdapter,
    target_user: str,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> bool:
    """Install Docker Engine + Compose plugin if missing.

    Returns True when newly installed so the caller reconnects SSH for the docker group.
    """
    check = await ssh.run_command(
        "command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && echo OK || echo MISSING",
        cancel_event=cancel_event,
        check=False,
    )
    if "OK" in check.stdout:
        if on_log:
            on_log("Docker and Docker Compose are already installed.")
        return False

    if on_log:
        on_log("Installing Docker Engine & Compose plugin via official repository...")
    for cmd in adapter.install_docker_commands(target_user):
        await ssh.run_command(
            cmd,
            on_stdout=on_log,
            on_stderr=on_log,
            use_sudo=True,
            cancel_event=cancel_event,
            check=True,
        )
    if on_log and target_user != "root":
        on_log(
            f"Added '{target_user}' to docker group. Reconnecting SSH session so group membership takes effect."
        )
    return True


async def rollback_dockerfile_container(
    ssh: AsyncSSHClient,
    service_name: str,
    app_port: int,
    env_file: str | None = None,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Rollback a Dockerfile-managed container to its preserved ':prev' image tag."""
    safe_name = validate_service_name(service_name)
    image_prev = f"{safe_name}:{DOCKER_PREV_TAG_SUFFIX}"
    env_flag = f"--env-file {quote_arg(env_file)} " if env_file else ""
    port_binding = f"127.0.0.1:{int(app_port)}:{int(app_port)}"
    cmd = (
        f"docker image inspect {quote_arg(image_prev)} >/dev/null 2>&1 && "
        f"(docker rm -f {quote_arg(safe_name)} >/dev/null 2>&1 || true) && "
        f"docker run -d --name {quote_arg(safe_name)} --restart unless-stopped "
        f"{env_flag}-p {quote_arg(port_binding)} {quote_arg(image_prev)}"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )


async def prune_docker_images(
    ssh: AsyncSSHClient,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Remove dangling Docker images while keeping tagged images (including ':prev')."""
    await ssh.run_command(
        "docker image prune -f",
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=False,
    )


async def deploy_docker_compose(
    ssh: AsyncSSHClient,
    workdir: str,
    compose_file: str,
    env_file: str | None,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Build and start an existing Docker Compose stack."""
    compose_path = posixpath.join(workdir, compose_file)
    env_flag = f"--env-file {quote_arg(env_file)} " if env_file else ""
    cmd = (
        f"cd {quote_arg(workdir)} && "
        f"docker compose {env_flag}-f {quote_arg(compose_path)} up -d --build --remove-orphans"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        use_pty=False,
        cancel_event=cancel_event,
        check=True,
    )


async def deploy_dockerfile(
    ssh: AsyncSSHClient,
    workdir: str,
    service_name: str,
    app_port: int,
    env_file: str | None,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Build a Dockerfile image (preserving previous tag for rollback) and run container."""
    safe_name = validate_service_name(service_name)
    image_latest = f"{safe_name}:latest"
    image_prev = f"{safe_name}:{DOCKER_PREV_TAG_SUFFIX}"
    env_flag = f"--env-file {quote_arg(env_file)} " if env_file else ""
    # Bind published port to 127.0.0.1 to avoid bypassing ufw via iptables.
    port_binding = f"127.0.0.1:{int(app_port)}:{int(app_port)}"

    cmd = (
        f"cd {quote_arg(workdir)} && "
        f"(docker image inspect {quote_arg(image_latest)} >/dev/null 2>&1 "
        f"&& docker tag {quote_arg(image_latest)} {quote_arg(image_prev)} || true) && "
        f"docker build -t {quote_arg(image_latest)} . && "
        f"(docker rm -f {quote_arg(safe_name)} >/dev/null 2>&1 || true) && "
        f"docker run -d --name {quote_arg(safe_name)} --restart unless-stopped "
        f"{env_flag}-p {quote_arg(port_binding)} {quote_arg(image_latest)}"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )
