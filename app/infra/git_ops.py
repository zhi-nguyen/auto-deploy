"""Secure Git clone operations on VPS using ephemeral deploy key or GIT_ASKPASS token."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable

from app.core.constants import POSIX_ENV_FILE_MODE, POSIX_EXEC_MODE
from app.core.security import quote_arg, validate_git_branch, validate_git_url
from app.infra.os_adapters.base import OsAdapter
from app.infra.ssh_client import AsyncSSHClient, RemoteCommandError


async def clone_git_release(
    ssh: AsyncSSHClient,
    adapter: OsAdapter,
    repo_url: str,
    branch: str,
    target_dir: str,
    *,
    deploy_key_content: str | None = None,
    git_token: str | None = None,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Shallow-clone a Git branch into target_dir without persisting credentials."""
    safe_url = validate_git_url(repo_url)
    safe_branch = validate_git_branch(branch)

    check_git = await ssh.run_command(
        "command -v git >/dev/null 2>&1 && echo OK || echo MISSING",
        check=False,
    )
    if "OK" not in check_git.stdout:
        if on_log:
            on_log("Git not found — installing...")
        await ssh.run_command(
            adapter.install_git_command(),
            on_stdout=on_log,
            on_stderr=on_log,
            use_sudo=True,
            cancel_event=cancel_event,
            check=True,
        )

    suffix = uuid.uuid4().hex[:10]
    tmp_key = f"/tmp/.autodeploy-key-{suffix}"
    tmp_askpass = f"/tmp/.autodeploy-askpass-{suffix}.sh"
    tmp_token = f"/tmp/.autodeploy-token-{suffix}"

    try:
        env_prefix = "GIT_TERMINAL_PROMPT=0"
        if deploy_key_content and deploy_key_content.strip():
            normalized = deploy_key_content.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"
            await ssh.upload_bytes(normalized.encode("utf-8"), tmp_key, mode=POSIX_ENV_FILE_MODE)
            ssh_cmd = f"ssh -i {tmp_key} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
            env_prefix += f" GIT_SSH_COMMAND={quote_arg(ssh_cmd)}"
        elif git_token and git_token.strip():
            # Avoid passing secrets on argv or saving them into .git/config.
            await ssh.upload_bytes(
                git_token.strip().encode("utf-8"),
                tmp_token,
                mode=POSIX_ENV_FILE_MODE,
            )
            askpass_script = (
                "#!/bin/sh\n"
                'case "$1" in\n'
                '  *Username*) echo "x-access-token" ;;\n'
                f'  *) cat {quote_arg(tmp_token)} ;;\n'
                "esac\n"
            )
            await ssh.upload_bytes(
                askpass_script.encode("utf-8"),
                tmp_askpass,
                mode=POSIX_EXEC_MODE,
            )
            env_prefix += f" GIT_ASKPASS={quote_arg(tmp_askpass)}"

        clone_cmd = (
            f"{env_prefix} git clone --depth 1 --branch {quote_arg(safe_branch)} "
            f"{quote_arg(safe_url)} {quote_arg(target_dir)}"
        )
        try:
            await ssh.run_command(
                clone_cmd,
                on_stdout=on_log,
                on_stderr=on_log,
                cancel_event=cancel_event,
                check=True,
            )
        except RemoteCommandError as exc:
            err_lower = str(exc).lower()
            if git_token and ("permission denied" in err_lower or "cannot run" in err_lower):
                raise RemoteCommandError(
                    exc.exit_status,
                    f"{exc} (Check if /tmp is mounted with 'noexec', which blocks GIT_ASKPASS.)",
                ) from exc
            raise
    finally:
        # Always wipe temporary deploy keys / askpass files from VPS /tmp.
        await ssh.run_command(
            f"rm -f {quote_arg(tmp_key)} {quote_arg(tmp_askpass)} {quote_arg(tmp_token)}",
            check=False,
        )
