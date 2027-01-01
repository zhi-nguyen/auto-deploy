"""Docker deploy operations for existing Compose and Dockerfile projects."""

from __future__ import annotations

import asyncio
import posixpath
from collections.abc import Callable

from app.core.constants import (
    COMPOSE_FILENAMES,
    CURRENT_SYMLINK_NAME,
    DOCKER_PREV_TAG_SUFFIX,
    ENV_FILENAME,
    RELEASES_DIR_NAME,
)
from app.core.security import (
    ensure_safe_subpath,
    quote_arg,
    validate_release_id,
    validate_service_name,
    validate_shared_relpath,
)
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


def _build_volume_flags(
    shared_items: list[str] | None,
    shared_dir: str | None,
) -> str:
    if not shared_items or not shared_dir:
        return ""
    flags: list[str] = []
    for raw_item in shared_items:
        rel = validate_shared_relpath(raw_item)
        if rel == ENV_FILENAME:
            continue
        host_path = posixpath.join(shared_dir, rel)
        flags.append(f"-v {quote_arg(f'{host_path}:/app/{rel}')}")
    return (" ".join(flags) + " ") if flags else ""


async def rollback_dockerfile_container(
    ssh: AsyncSSHClient,
    service_name: str,
    app_port: int,
    env_file: str | None = None,
    *,
    shared_items: list[str] | None = None,
    shared_dir: str | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Rollback a Dockerfile-managed container to its preserved ':prev' image tag."""
    safe_name = validate_service_name(service_name)
    image_prev = f"{safe_name}:{DOCKER_PREV_TAG_SUFFIX}"
    env_flag = f"--env-file {quote_arg(env_file)} " if env_file else ""
    vol_flags = _build_volume_flags(shared_items, shared_dir)
    port_binding = f"127.0.0.1:{int(app_port)}:{int(app_port)}"
    cmd = (
        f"docker image inspect {quote_arg(image_prev)} >/dev/null 2>&1 && "
        f"(docker rm -f {quote_arg(safe_name)} >/dev/null 2>&1 || true) && "
        f"docker run -d --name {quote_arg(safe_name)} --restart unless-stopped "
        f"{env_flag}{vol_flags}-p {quote_arg(port_binding)} {quote_arg(image_prev)}"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )


async def find_compose_file_in_dir(ssh: AsyncSSHClient, release_dir: str) -> str | None:
    """Detect which Compose filename exists inside a release directory on the VPS."""
    checks = " ".join(
        f"[ -f {quote_arg(posixpath.join(release_dir, name))} ] && echo {quote_arg(name)} && exit 0;"
        for name in COMPOSE_FILENAMES
    )
    res = await ssh.run_command(f"{checks} true", check=False)
    found = res.stdout.strip().splitlines()
    if found and found[0].strip() in COMPOSE_FILENAMES:
        return found[0].strip()
    return None


async def rollback_docker_compose(
    ssh: AsyncSSHClient,
    vps_path: str,
    service_name: str,
    target_release_id: str,
    env_file: str | None = None,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> str:
    """Redeploy a previous Compose release using the stable project name and swap current."""
    safe_id = validate_release_id(target_release_id)
    safe_project = validate_service_name(service_name)
    target_dir = ensure_safe_subpath(
        vps_path,
        posixpath.join(vps_path, RELEASES_DIR_NAME, safe_id),
    )
    compose_file = await find_compose_file_in_dir(ssh, target_dir)
    if not compose_file:
        raise FileNotFoundError(f"No compose file found in release '{safe_id}'.")
    await deploy_docker_compose(
        ssh,
        target_dir,
        compose_file,
        env_file,
        project_name=safe_project,
        cancel_event=cancel_event,
        on_log=on_log,
    )
    current_link = posixpath.join(vps_path, CURRENT_SYMLINK_NAME)
    tmp_link = f"{current_link}.tmp"
    await ssh.run_command(
        f"ln -sfn {quote_arg(target_dir)} {quote_arg(tmp_link)} "
        f"&& mv -Tf {quote_arg(tmp_link)} {quote_arg(current_link)}",
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )
    return target_dir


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
    project_name: str | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Build and start a Docker Compose stack using a stable project name across releases."""
    compose_path = posixpath.join(workdir, compose_file)
    project_flag = f"-p {quote_arg(validate_service_name(project_name))} " if project_name else ""
    env_flag = f"--env-file {quote_arg(env_file)} " if env_file else ""
    cmd = (
        f"cd {quote_arg(workdir)} && "
        f"docker compose {project_flag}{env_flag}-f {quote_arg(compose_path)} up -d --build --remove-orphans"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        use_pty=False,
        cancel_event=cancel_event,
        check=True,
    )


async def has_docker_image(ssh: AsyncSSHClient, image_ref: str) -> bool:
    """Return True if the specified Docker image tag exists locally on the VPS."""
    res = await ssh.run_command(
        f"docker image inspect {quote_arg(image_ref)} >/dev/null 2>&1 && echo YES || echo NO",
        check=False,
    )
    return "YES" in res.stdout


async def remove_docker_container(ssh: AsyncSSHClient, service_name: str) -> None:
    """Force-remove a Docker container if it exists."""
    safe_name = validate_service_name(service_name)
    await ssh.run_command(
        f"docker rm -f {quote_arg(safe_name)} >/dev/null 2>&1 || true",
        check=False,
    )


async def build_dockerfile_image(
    ssh: AsyncSSHClient,
    workdir: str,
    service_name: str,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Tag previous ':latest' image as ':prev' (if present) and build the new image."""
    safe_name = validate_service_name(service_name)
    image_latest = f"{safe_name}:latest"
    image_prev = f"{safe_name}:{DOCKER_PREV_TAG_SUFFIX}"
    cmd = (
        f"cd {quote_arg(workdir)} && "
        f"(docker image inspect {quote_arg(image_latest)} >/dev/null 2>&1 "
        f"&& docker tag {quote_arg(image_latest)} {quote_arg(image_prev)} || true) && "
        f"docker build -t {quote_arg(image_latest)} ."
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )


async def run_dockerfile_container(
    ssh: AsyncSSHClient,
    service_name: str,
    app_port: int,
    env_file: str | None,
    *,
    shared_items: list[str] | None = None,
    shared_dir: str | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Replace any existing container with the newly built ':latest' image."""
    safe_name = validate_service_name(service_name)
    image_latest = f"{safe_name}:latest"
    env_flag = f"--env-file {quote_arg(env_file)} " if env_file else ""
    vol_flags = _build_volume_flags(shared_items, shared_dir)
    # Bind published port to 127.0.0.1 to avoid bypassing ufw via iptables.
    port_binding = f"127.0.0.1:{int(app_port)}:{int(app_port)}"
    cmd = (
        f"(docker rm -f {quote_arg(safe_name)} >/dev/null 2>&1 || true) && "
        f"docker run -d --name {quote_arg(safe_name)} --restart unless-stopped "
        f"{env_flag}{vol_flags}-p {quote_arg(port_binding)} {quote_arg(image_latest)}"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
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
    shared_items: list[str] | None = None,
    shared_dir: str | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Build a Dockerfile image (preserving previous tag for rollback) and run container."""
    await build_dockerfile_image(
        ssh,
        workdir,
        service_name,
        cancel_event=cancel_event,
        on_log=on_log,
    )
    await run_dockerfile_container(
        ssh,
        service_name,
        app_port,
        env_file,
        shared_items=shared_items,
        shared_dir=shared_dir,
        cancel_event=cancel_event,
        on_log=on_log,
    )
