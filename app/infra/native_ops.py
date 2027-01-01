"""Native VPS deployment operations using releases/ + shared/ + current layout."""

from __future__ import annotations

import asyncio
import posixpath
import uuid
from collections.abc import Callable

from app.core.constants import (
    CURRENT_SYMLINK_NAME,
    ENV_FILENAME,
    HTTP_OK_MAX,
    HTTP_OK_MIN,
    PIDS_DIR_NAME,
    POSIX_ENV_FILE_MODE,
    POSIX_FILE_MODE,
    RELEASES_DIR_NAME,
    SHARED_DIR_NAME,
    SYSTEMD_UNIT_PREFIX,
)
from app.core.security import (
    SecurityValidationError,
    ensure_safe_subpath,
    quote_arg,
    validate_release_id,
    validate_service_name,
    validate_shared_relpath,
    validate_vps_path,
    validate_vps_user,
)
from app.infra.os_adapters.base import OsAdapter
from app.infra.os_adapters.debian_ubuntu import DebianUbuntuAdapter
from app.infra.ssh_client import AsyncSSHClient
from app.services.template_gen import generate_systemd_unit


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


async def ensure_vps_path_writable(
    ssh: AsyncSSHClient,
    vps_path: str,
    vps_user: str,
    *,
    can_use_sudo: bool = False,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Create VPS_PATH owned by vps_user via sudo when missing or unwritable."""
    safe_path = validate_vps_path(vps_path)
    safe_user = validate_vps_user(vps_user)
    probe = await ssh.run_command(
        f"[ -d {quote_arg(safe_path)} ] && [ -w {quote_arg(safe_path)} ] && echo OK || echo NEED",
        cancel_event=cancel_event,
        check=False,
    )
    if "OK" in probe.stdout or not can_use_sudo:
        return
    if on_log:
        on_log(f"Creating/preparing {safe_path} owned by '{safe_user}' via sudo...")
    await ssh.run_command(
        f"install -d -m 0755 -o {quote_arg(safe_user)} -g {quote_arg(safe_user)} {quote_arg(safe_path)}",
        on_stdout=on_log,
        on_stderr=on_log,
        use_sudo=True,
        cancel_event=cancel_event,
        check=True,
    )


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
    """Symlink persistent shared/ entries into the new release without wiping seed files."""
    cmds: list[str] = []
    for item in shared_items:
        rel = validate_shared_relpath(item)
        src = posixpath.join(shared_dir, rel)
        dst = ensure_safe_subpath(vps_path, posixpath.join(release_dir, rel))
        dst_parent = posixpath.dirname(dst)
        if rel == ENV_FILENAME:
            seed_copy = (
                f"([ ! -s {quote_arg(src)} ] && [ -f {quote_arg(dst)} ] "
                f"&& [ ! -L {quote_arg(dst)} ] && cp -p {quote_arg(dst)} {quote_arg(src)} "
                f"&& chmod {oct(POSIX_ENV_FILE_MODE)[2:]} {quote_arg(src)} || true)"
            )
        else:
            # Copy non-existing seed files into shared/ before replacing dst with symlink.
            seed_copy = (
                f"([ -d {quote_arg(dst)} ] && [ ! -L {quote_arg(dst)} ] "
                f"&& cp -rn {quote_arg(dst)}/. {quote_arg(src)}/ 2>/dev/null || true)"
            )
        cmds.append(
            f"mkdir -p {quote_arg(dst_parent)} && {seed_copy} && rm -rf {quote_arg(dst)} "
            f"&& ln -sfn {quote_arg(src)} {quote_arg(dst)}"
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


def systemd_unit_name(service_name: str) -> str:
    """Return canonical systemd unit filename managed by Auto Deploy."""
    return f"{SYSTEMD_UNIT_PREFIX}{validate_service_name(service_name)}.service"


async def get_current_release_target(
    ssh: AsyncSSHClient,
    vps_path: str,
) -> str | None:
    """Return resolved directory currently targeted by the current symlink, if any."""
    current_link = posixpath.join(vps_path, CURRENT_SYMLINK_NAME)
    releases_dir = posixpath.join(vps_path, RELEASES_DIR_NAME)
    res = await ssh.run_command(
        f"readlink -f {quote_arg(current_link)} 2>/dev/null || true",
        check=False,
    )
    resolved = res.stdout.strip()
    if resolved and resolved.startswith(releases_dir + "/"):
        return resolved
    return None


async def stop_native_pid_service(
    ssh: AsyncSSHClient,
    shared_dir: str,
    service_name: str,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Gracefully stop a previously launched PID-managed process group (TERM -> KILL)."""
    safe_name = validate_service_name(service_name)
    pid_file = posixpath.join(shared_dir, PIDS_DIR_NAME, f"{safe_name}.pid")
    stop_cmd = (
        f"if [ -f {quote_arg(pid_file)} ]; then "
        f"PID=$(cat {quote_arg(pid_file)} 2>/dev/null || true); "
        "if [ -n \"$PID\" ] && kill -0 \"$PID\" 2>/dev/null; then "
        "kill -TERM -\"$PID\" 2>/dev/null || kill -TERM \"$PID\" 2>/dev/null || true; "
        "for _ in 1 2 3 4 5; do kill -0 \"$PID\" 2>/dev/null || break; sleep 1; done; "
        "kill -KILL -\"$PID\" 2>/dev/null || kill -KILL \"$PID\" 2>/dev/null || true; "
        "fi; "
        f"rm -f {quote_arg(pid_file)}; "
        "fi"
    )
    await ssh.run_command(
        stop_cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=False,
    )


async def start_native_service(
    ssh: AsyncSSHClient,
    *,
    vps_path: str,
    vps_user: str,
    service_name: str,
    start_command: str,
    shared_dir: str,
    shared_env_path: str,
    current_link: str,
    can_use_systemd: bool = False,
    on_mode_selected: Callable[[str], None] | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> str:
    """Start or restart a native app via systemd (preferred) or setsid + pidfile fallback."""
    safe_name = validate_service_name(service_name)
    use_systemd = False
    if can_use_systemd:
        probe = await ssh.run_command(
            "command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && echo YES || echo NO",
            cancel_event=cancel_event,
            check=False,
        )
        use_systemd = "YES" in probe.stdout

    if use_systemd:
        if on_mode_selected:
            on_mode_selected("systemd")
        unit_name = systemd_unit_name(safe_name)
        unit_path = posixpath.join("/etc/systemd/system", unit_name)
        bak_path = f"{unit_path}.autodeploy.bak"
        unit_content = generate_systemd_unit(
            safe_name,
            current_link,
            start_command,
            vps_user,
            shared_env_path,
        )
        tmp_unit = f"/tmp/autodeploy-unit-{uuid.uuid4().hex[:10]}.service"
        try:
            await ssh.upload_bytes(unit_content.encode("utf-8"), tmp_unit, mode=POSIX_FILE_MODE)
            await ssh.run_command(
                f"([ -f {quote_arg(unit_path)} ] && cp -p {quote_arg(unit_path)} {quote_arg(bak_path)} || rm -f {quote_arg(bak_path)}) && "
                f"install -m 0644 -o root -g root {quote_arg(tmp_unit)} {quote_arg(unit_path)} && "
                f"systemctl daemon-reload && systemctl enable {quote_arg(unit_name)} && "
                f"systemctl restart {quote_arg(unit_name)}",
                on_stdout=on_log,
                on_stderr=on_log,
                use_sudo=True,
                cancel_event=cancel_event,
                check=True,
            )
            await ssh.run_command(
                f"sleep 1 && systemctl is-active --quiet {quote_arg(unit_name)}",
                on_stdout=on_log,
                on_stderr=on_log,
                use_sudo=True,
                cancel_event=cancel_event,
                check=True,
            )
        finally:
            await ssh.run_command(f"rm -f {quote_arg(tmp_unit)}", check=False)
        if on_log:
            on_log(f"Started native app via systemd unit '{unit_name}'.")
        return "systemd"

    if on_mode_selected:
        on_mode_selected("pidfile")
    await stop_native_pid_service(
        ssh,
        shared_dir,
        safe_name,
        cancel_event=cancel_event,
        on_log=on_log,
    )
    pids_dir = posixpath.join(shared_dir, PIDS_DIR_NAME)
    pid_file = posixpath.join(pids_dir, f"{safe_name}.pid")
    log_file = posixpath.join(shared_dir, "logs", f"{safe_name}.log")
    # Parse .env literally (no shell eval) so spaces, '&', or '$' in values never break startup.
    env_loader = (
        f"if [ -f {quote_arg(shared_env_path)} ]; then "
        "while IFS= read -r _ad_line || [ -n \"$_ad_line\" ]; do "
        "case \"$_ad_line\" in ''|'#'*) continue ;; esac; "
        "_ad_line=\"${_ad_line#export }\"; "
        "case \"$_ad_line\" in *=*) ;; *) continue ;; esac; "
        "_ad_k=\"${_ad_line%%=*}\"; _ad_v=\"${_ad_line#*=}\"; "
        "_ad_k=\"${_ad_k%\"${_ad_k##*[![:space:]]}\"}\"; "
        "_ad_k=\"${_ad_k#\"${_ad_k%%[![:space:]]*}\"}\"; "
        "case \"$_ad_v\" in "
        "\\\"*\\\") _ad_v=\"${_ad_v#\\\"}\"; _ad_v=\"${_ad_v%\\\"}\" ;; "
        "\\'*\\') _ad_v=\"${_ad_v#\\'}\"; _ad_v=\"${_ad_v%\\'}\" ;; "
        "esac; "
        "case \"$_ad_k\" in [A-Za-z_]*[!A-Za-z0-9_]*|'') continue ;; "
        "[A-Za-z_]*) export \"$_ad_k=$_ad_v\" ;; esac; "
        f"done < {quote_arg(shared_env_path)}; fi"
    )
    wrapped_cmd = f"{env_loader}; {start_command}"
    # Group backgrounding in braces so $! captures the setsid leader PID (PGID), not a subshell.
    start_cmd = (
        f"mkdir -p {quote_arg(posixpath.dirname(log_file))} {quote_arg(pids_dir)} && "
        f"cd {quote_arg(current_link)} && "
        f"{{ setsid bash -lc {quote_arg(wrapped_cmd)} >> {quote_arg(log_file)} 2>&1 < /dev/null & "
        "NEW_PID=$!; }; "
        f"echo \"$NEW_PID\" > {quote_arg(pid_file)}; "
        "sleep 1; "
        "kill -0 \"$NEW_PID\" 2>/dev/null || "
        f"(echo \"Process failed immediately on startup. Check {log_file}\" >&2; exit 1)"
    )
    await ssh.run_command(
        start_cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        cancel_event=cancel_event,
        check=True,
    )
    if on_log:
        on_log(f"Started native app via setsid (PID saved in {pid_file}, env sourced).")
    return "pidfile"


async def restore_systemd_unit_backup(
    ssh: AsyncSSHClient,
    service_name: str,
    *,
    use_sudo: bool = True,
    on_log: Callable[[str], None] | None = None,
) -> bool:
    """Restore previous systemd unit backup on failed deploy and restart it."""
    unit_name = systemd_unit_name(service_name)
    unit_path = posixpath.join("/etc/systemd/system", unit_name)
    bak_path = f"{unit_path}.autodeploy.bak"
    probe = await ssh.run_command(
        f"[ -f {quote_arg(bak_path)} ] && echo HAS_BAK || echo NO_BAK",
        use_sudo=use_sudo,
        check=False,
    )
    if "HAS_BAK" in probe.stdout:
        await ssh.run_command(
            f"mv -f {quote_arg(bak_path)} {quote_arg(unit_path)} && "
            f"systemctl daemon-reload && systemctl restart {quote_arg(unit_name)}",
            on_stdout=on_log,
            on_stderr=on_log,
            use_sudo=use_sudo,
            check=False,
        )
        if on_log:
            on_log(f"Restored previous systemd unit backup and restarted '{unit_name}'.")
        return True
    return await restart_systemd_if_present(
        ssh,
        service_name,
        use_sudo=use_sudo,
        on_log=on_log,
    )


async def finalize_systemd_unit_backup(
    ssh: AsyncSSHClient,
    service_name: str,
    *,
    use_sudo: bool = True,
) -> None:
    """Remove temporary systemd unit backup after healthcheck succeeds."""
    unit_name = systemd_unit_name(service_name)
    bak_path = f"{posixpath.join('/etc/systemd/system', unit_name)}.autodeploy.bak"
    await ssh.run_command(f"rm -f {quote_arg(bak_path)}", use_sudo=use_sudo, check=False)


async def restart_systemd_if_present(
    ssh: AsyncSSHClient,
    service_name: str,
    *,
    use_sudo: bool = True,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> bool:
    """Restart the managed systemd unit when installed on the VPS."""
    unit_name = systemd_unit_name(service_name)
    unit_path = posixpath.join("/etc/systemd/system", unit_name)
    probe = await ssh.run_command(
        f"[ -f {quote_arg(unit_path)} ] && command -v systemctl >/dev/null 2>&1 && echo YES || echo NO",
        check=False,
    )
    if "YES" not in probe.stdout:
        return False
    await ssh.run_command(
        f"systemctl restart {quote_arg(unit_name)}",
        on_stdout=on_log,
        on_stderr=on_log,
        use_sudo=use_sudo,
        cancel_event=cancel_event,
        check=True,
    )
    if on_log:
        on_log(f"Restarted systemd service '{unit_name}'.")
    return True


async def rollback_native_release(
    ssh: AsyncSSHClient,
    vps_path: str,
    target_release_id: str,
    *,
    service_name: str | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> str:
    """Atomically switch current symlink back to a verified release and restart systemd unit if present."""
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
    if service_name:
        await restart_systemd_if_present(
            ssh,
            service_name,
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
    """Delete releases beyond max_keep while protecting current and skipping invalid folder names."""
    releases, current_id = await list_releases(ssh, vps_path)
    valid_releases: list[str] = []
    for rel_id in releases:
        try:
            valid_releases.append(validate_release_id(rel_id))
        except SecurityValidationError:
            if on_log:
                on_log(f"Skipping non-standard entry in releases/: {rel_id!r}")

    keep = set(valid_releases[: max(1, max_keep)])
    if current_id:
        keep.add(current_id)

    removed: list[str] = []
    for safe_id in valid_releases:
        if safe_id in keep:
            continue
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
    adapter: OsAdapter | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> bool:
    """Poll http://127.0.0.1:<port><path> on the VPS until 2xx/3xx or timeout."""
    active_adapter = adapter or DebianUbuntuAdapter()
    cmd = active_adapter.healthcheck_curl_command(port, path)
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
