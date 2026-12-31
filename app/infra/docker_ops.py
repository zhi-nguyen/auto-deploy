"""Docker deploy operations for existing Compose and Dockerfile projects."""

from __future__ import annotations

import asyncio
import posixpath
from collections.abc import Callable

from app.core.constants import DOCKER_PREV_TAG_SUFFIX
from app.core.security import quote_arg, validate_service_name
from app.infra.ssh_client import AsyncSSHClient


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
