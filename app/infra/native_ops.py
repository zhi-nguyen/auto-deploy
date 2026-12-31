"""Native VPS deployment operations using releases/ + shared/ + current layout."""

from __future__ import annotations

import asyncio
import posixpath
from collections.abc import Callable

from app.core.constants import (
    CURRENT_SYMLINK_NAME,
    ENV_FILENAME,
    HTTP_OK_MAX,
    HTTP_OK_MIN,
    POSIX_ENV_FILE_MODE,
    RELEASES_DIR_NAME,
    SHARED_DIR_NAME,
)
from app.core.security import (
    ensure_safe_subpath,
    quote_arg,
    validate_release_id,
    validate_shared_relpath,
)
from app.infra.os_adapters.debian_ubuntu import DebianUbuntuAdapter
from app.infra.ssh_client import AsyncSSHClient


def build_release_paths(vps_path: str, release_id: str) -> dict[str, str]:
    """Compute canonical release/shared/current POSIX paths."""
    releases_dir = posixpath.join(vps_path, RELEASES_DIR_NAME)
    shared_dir = posixpath.join(vps_path, SHARED_DIR_NAME)
    release_dir = posixpath.join(releases_dir, release_id)
    current_link = posixpath.join(vps_path, CURRENT_SYMLINK_NAME)
    return {
        "releases_dir": releases_dir,
        "shared_dir": shared_dir,
        "release_dir": release_dir,
        "current_link": current_link,
        "shared_env": posixpath.join(shared_dir, ENV_FILENAME),
    }


async def prepare_native_directories(
    ssh: AsyncSSHClient,
    vps_path: str,
    release_id: str,
    shared_items: list[str],
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> dict[str, str]:
    """Ensure releases/, shared/, and persistent subdirectories exist."""
    paths = build_release_paths(vps_path, release_id)
    cmds = [
        f"mkdir -p {quote_arg(paths['releases_dir'])} {quote_arg(paths['shared_dir'])} {quote_arg(paths['release_dir'])}",
    ]
    for item in shared_items:
        rel = validate_shared_relpath(item)
        shared_target = posixpath.join(paths["shared_dir"], rel)
        if rel == ENV_FILENAME:
            cmds.append(
                f"touch {quote_arg(shared_target)} && chmod {oct(POSIX_ENV_FILE_MODE)[2:]} {quote_arg(shared_target)}"
            )
        else:
            cmds.append(f"mkdir -p {quote_arg(shared_target)}")
    await ssh.run_command(
        " && ".join(cmds),
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )
    return paths


async def write_shared_env(
    ssh: AsyncSSHClient,
    shared_env_path: str,
    env_content: str,
) -> None:
    """Write .env content to shared/.env with strict 0600 permissions (LF normalized)."""
    normalized = env_content.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    await ssh.upload_bytes(
        normalized.encode("utf-8"),
        shared_env_path,
        mode=POSIX_ENV_FILE_MODE,
    )


async def link_shared_items(
    ssh: AsyncSSHClient,
    vps_path: str,
    release_dir: str,
    shared_dir: str,
    shared_items: list[str],
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Symlink persistent shared/ entries into the new release directory."""
    cmds: list[str] = []
    for item in shared_items:
        rel = validate_shared_relpath(item)
        src = posixpath.join(shared_dir, rel)
        dst = ensure_safe_subpath(vps_path, posixpath.join(release_dir, rel))
        dst_parent = posixpath.dirname(dst)
        cmds.append(
            f"mkdir -p {quote_arg(dst_parent)} && rm -rf {quote_arg(dst)} && ln -sfn {quote_arg(src)} {quote_arg(dst)}"
        )
    if cmds:
        await ssh.run_command(
            " && ".join(cmds),
            on_stdout=on_log,
            on_stderr=on_log,
            cancel_event=cancel_event,
            check=True,
        )


async def switch_current_symlink(
    ssh: AsyncSSHClient,
    release_dir: str,
    current_link: str,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Atomically swap the current symlink to point at the newly prepared release."""
    tmp_link = f"{current_link}.tmp"
    cmd = (
        f"ln -sfn {quote_arg(release_dir)} {quote_arg(tmp_link)} "
        f"&& mv -Tf {quote_arg(tmp_link)} {quote_arg(current_link)}"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )


async def cleanup_failed_release(
    ssh: AsyncSSHClient,
    vps_path: str,
    release_dir: str,
) -> None:
    """Safely remove an incomplete release directory strictly under VPS_PATH."""
    safe_target = ensure_safe_subpath(vps_path, release_dir)
    await ssh.run_command(f"rm -rf {quote_arg(safe_target)}", check=False)


async def list_releases(
    ssh: AsyncSSHClient,
    vps_path: str,
) -> tuple[list[str], str | None]:
    """Return (releases newest-first, current_release_id)."""
    releases_dir = posixpath.join(vps_path, RELEASES_DIR_NAME)
    current_link = posixpath.join(vps_path, CURRENT_SYMLINK_NAME)
    cmd = (
        f"echo __CUR__=$(readlink -f {quote_arg(current_link)} 2>/dev/null || true); "
        f"ls -1r {quote_arg(releases_dir)} 2>/dev/null || true"
    )
    res = await ssh.run_command(cmd, check=False)
    current_id: str | None = None
    releases: list[str] = []
    for raw_line in res.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("__CUR__="):
            resolved = line[len("__CUR__=") :].strip()
            if resolved.startswith(releases_dir + "/"):
                current_id = posixpath.basename(resolved)
        else:
            releases.append(line)
    return releases, current_id


async def rollback_native_release(
    ssh: AsyncSSHClient,
    vps_path: str,
    target_release_id: str,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> str:
    """Atomically switch current symlink back to a verified existing release."""
    safe_id = validate_release_id(target_release_id)
    target_dir = ensure_safe_subpath(
        vps_path,
        posixpath.join(vps_path, RELEASES_DIR_NAME, safe_id),
    )
    exists_res = await ssh.run_command(
        f"[ -d {quote_arg(target_dir)} ] && echo OK || echo MISSING",
        check=False,
    )
    if "OK" not in exists_res.stdout:
        raise FileNotFoundError(f"Release directory not found on VPS: {safe_id}")
    current_link = posixpath.join(vps_path, CURRENT_SYMLINK_NAME)
    await switch_current_symlink(
        ssh,
        target_dir,
        current_link,
        cancel_event=cancel_event,
        on_log=on_log,
    )
    return target_dir


async def prune_old_releases(
    ssh: AsyncSSHClient,
    vps_path: str,
    max_keep: int,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> list[str]:
    """Delete releases beyond max_keep while strictly protecting current and valid subpaths."""
    releases, current_id = await list_releases(ssh, vps_path)
    keep = set(releases[: max(1, max_keep)])
    if current_id:
        keep.add(current_id)

    removed: list[str] = []
    for rel_id in releases:
        if rel_id in keep:
            continue
        safe_id = validate_release_id(rel_id)
        target_dir = ensure_safe_subpath(
            vps_path,
            posixpath.join(vps_path, RELEASES_DIR_NAME, safe_id),
        )
        await ssh.run_command(
            f"rm -rf {quote_arg(target_dir)}",
            on_stdout=on_log,
            on_stderr=on_log,
            cancel_event=cancel_event,
            check=False,
        )
        removed.append(safe_id)
    if on_log and removed:
        on_log(f"Pruned {len(removed)} old release(s): {', '.join(removed)}")
    return removed


async def run_http_healthcheck(
    ssh: AsyncSSHClient,
    port: int,
    path: str,
    timeout_seconds: int,
    interval_seconds: int,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> bool:
    """Poll http://127.0.0.1:<port><path> on the VPS until 2xx/3xx or timeout."""
    adapter = DebianUbuntuAdapter()
    cmd = adapter.healthcheck_curl_command(port, path)
    elapsed = 0
    while elapsed <= timeout_seconds:
        if cancel_event is not None and cancel_event.is_set():
            return False
        res = await ssh.run_command(cmd, timeout=15, cancel_event=cancel_event, check=False)
        code_str = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else "000"
        if code_str.isdigit():
            code = int(code_str)
            if HTTP_OK_MIN <= code <= HTTP_OK_MAX:
                if on_log:
                    on_log(f"Healthcheck passed on 127.0.0.1:{port}{path} (HTTP {code}).")
                return True
        if on_log:
            on_log(f"Waiting for app readiness on 127.0.0.1:{port}{path} (got HTTP {code_str})...")
        await asyncio.sleep(interval_seconds)
        elapsed += interval_seconds
    return False
