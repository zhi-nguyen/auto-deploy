"""AsyncSSH client wrapper with TOFU verification, SFTP, streaming logs, and remote cancel."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asyncssh

from app.core.constants import (
    DEFAULT_SSH_COMMAND_TIMEOUT_SECONDS,
    DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_SSH_KEEPALIVE_INTERVAL_SECONDS,
    POSIX_FILE_MODE,
    REMOTE_CANCEL_GRACE_SECONDS,
)
from app.core.redactor import LineBufferedRedactor, SecretRedactor
from app.core.security import quote_arg
from app.infra.known_hosts import KnownHostsManager
from app.models.connection import HostFingerprintInfo, VPSConfig


class HostKeyVerificationError(Exception):
    """Raised when the remote host key is unknown (TOFU required) or mismatched."""

    def __init__(self, info: HostFingerprintInfo) -> None:
        super().__init__(info.message)
        self.info = info


class RemoteCommandError(Exception):
    """Raised when a remote shell command exits non-zero."""

    def __init__(self, exit_status: int, message: str = "") -> None:
        self.exit_status = exit_status
        super().__init__(message or f"Remote command exited with status {exit_status}")


@dataclass
class CommandResult:
    """Captured result from a remote command execution."""

    exit_status: int
    stdout: str
    stderr: str
    cancelled: bool = False


class _TofuSSHClient(asyncssh.SSHClient):
    """Validates server host key against KnownHostsManager during handshake."""

    def __init__(self, manager: KnownHostsManager, host: str, port: int) -> None:
        super().__init__()
        self._manager = manager
        self._host = host
        self._port = port
        self.host_info: HostFingerprintInfo | None = None

    def validate_host_public_key(
        self,
        host: str,
        addr: str,
        port: int,
        key: asyncssh.SSHKey,
    ) -> bool:
        info = self._manager.verify_key(self._host, self._port, key)
        self.host_info = info
        return info.status == "trusted"


async def fetch_server_host_key(
    host: str,
    port: int,
    timeout: int = DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
) -> asyncssh.SSHKey:
    """Fetch remote SSH server public key without authenticating (used for TOFU display)."""
    key = await asyncio.wait_for(
        asyncssh.get_server_host_key(host, port=port),
        timeout=timeout,
    )
    if key is None:
        raise ConnectionError(f"Unable to retrieve SSH host key from {host}:{port}.")
    return key


def _load_client_keys(config: VPSConfig) -> list[asyncssh.SSHKey]:
    passphrase = config.ssh_passphrase or None
    if config.ssh_key_content:
        key = asyncssh.import_private_key(config.ssh_key_content, passphrase=passphrase)
        return [key]
    if config.ssh_key_path:
        key_file = Path(config.ssh_key_path)
        if not key_file.is_file():
            raise FileNotFoundError(f"SSH key file not found: {config.ssh_key_path}")
        raw_text = key_file.read_text(encoding="utf-8", errors="strict")
        normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
        key = asyncssh.import_private_key(normalized, passphrase=passphrase)
        return [key]
    raise ValueError("No SSH private key provided.")


class AsyncSSHClient:
    """Async context manager wrapping an authenticated AsyncSSH connection."""

    def __init__(
        self,
        config: VPSConfig,
        known_hosts: KnownHostsManager,
        redactor: SecretRedactor | None = None,
        connect_timeout: int = DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS,
        command_timeout: int = DEFAULT_SSH_COMMAND_TIMEOUT_SECONDS,
        keepalive_interval: int = DEFAULT_SSH_KEEPALIVE_INTERVAL_SECONDS,
    ) -> None:
        self._config = config
        self._known_hosts = known_hosts
        self._redactor = redactor or SecretRedactor(config.secret_values())
        self._connect_timeout = connect_timeout
        self._command_timeout = command_timeout
        self._keepalive_interval = keepalive_interval
        self._conn: asyncssh.SSHClientConnection | None = None
        self._active_process: asyncssh.SSHClientProcess[str] | None = None
        self._active_use_pty: bool = False
        self.host_fingerprint: HostFingerprintInfo | None = None

    async def __aenter__(self) -> AsyncSSHClient:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def connect(self) -> None:
        """Verify host key via TOFU store and open SSH connection."""
        server_key = await fetch_server_host_key(
            self._config.vps_host,
            self._config.vps_port,
            timeout=self._connect_timeout,
        )
        host_info = self._known_hosts.verify_key(
            self._config.vps_host,
            self._config.vps_port,
            server_key,
        )
        self.host_fingerprint = host_info
        if host_info.status != "trusted":
            raise HostKeyVerificationError(host_info)

        client_keys = _load_client_keys(self._config)
        self._known_hosts.ensure_file()

        def _client_factory() -> _TofuSSHClient:
            return _TofuSSHClient(
                self._known_hosts,
                self._config.vps_host,
                self._config.vps_port,
            )

        self._conn = await asyncio.wait_for(
            asyncssh.connect(
                self._config.vps_host,
                port=self._config.vps_port,
                username=self._config.vps_user,
                client_keys=client_keys,
                known_hosts=str(self._known_hosts.path),
                client_factory=_client_factory,
                keepalive_interval=self._keepalive_interval,
                agent_path=None,
            ),
            timeout=self._connect_timeout,
        )

    async def close(self) -> None:
        """Close active SSH connection cleanly."""
        if self._conn is not None:
            self._conn.close()
            try:
                await asyncio.wait_for(self._conn.wait_closed(), timeout=5)
            except (TimeoutError, OSError, asyncssh.Error):
                pass
            self._conn = None

    async def reconnect(self) -> None:
        """Close and reopen SSH session (e.g. so new group memberships like docker apply)."""
        await self.close()
        await self.connect()

    def _require_conn(self) -> asyncssh.SSHClientConnection:
        if self._conn is None:
            raise ConnectionError("SSH connection is not open.")
        return self._conn

    async def cancel_active_command(self) -> None:
        """Attempt graceful-then-forced termination of the running remote process."""
        proc = self._active_process
        if proc is None:
            return
        try:
            if self._active_use_pty and proc.stdin is not None:
                proc.stdin.write("\x03")
        except (OSError, asyncssh.Error):
            pass
        try:
            proc.send_signal("INT")
        except (OSError, asyncssh.Error):
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=REMOTE_CANCEL_GRACE_SECONDS / 2)
            return
        except (TimeoutError, OSError, asyncssh.Error):
            pass
        try:
            proc.terminate()
        except (OSError, asyncssh.Error):
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=REMOTE_CANCEL_GRACE_SECONDS / 2)
            return
        except (TimeoutError, OSError, asyncssh.Error):
            pass
        try:
            proc.kill()
        except (OSError, asyncssh.Error):
            pass
        try:
            proc.close()
        except (OSError, asyncssh.Error):
            pass

    async def run_command(
        self,
        command: str,
        *,
        on_stdout: Callable[[str], None] | None = None,
        on_stderr: Callable[[str], None] | None = None,
        timeout: int | None = None,
        use_pty: bool = False,
        use_sudo: bool = False,
        cancel_event: asyncio.Event | None = None,
        check: bool = False,
    ) -> CommandResult:
        """Execute a remote command with line-buffered log redaction and cancel support."""
        if cancel_event is not None and cancel_event.is_set():
            if check:
                raise asyncio.CancelledError("Deploy cancelled before executing command.")
            return CommandResult(exit_status=-1, stdout="", stderr="", cancelled=True)

        conn = self._require_conn()
        actual_command = command
        stdin_payload: str | None = None

        if use_sudo and self._config.vps_user != "root":
            if self._config.sudo_password:
                actual_command = f"sudo -S -p '' bash -lc {quote_arg(command)}"
                stdin_payload = self._config.sudo_password + "\n"
            else:
                actual_command = f"sudo -n bash -lc {quote_arg(command)}"

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        def _handle_out(line: str) -> None:
            stdout_lines.append(line)
            if on_stdout is not None:
                on_stdout(line)

        def _handle_err(line: str) -> None:
            stderr_lines.append(line)
            if on_stderr is not None:
                on_stderr(line)

        out_buf = LineBufferedRedactor(self._redactor, _handle_out)
        err_buf = LineBufferedRedactor(self._redactor, _handle_err)

        term_type = "xterm" if use_pty else None
        proc = await conn.create_process(
            actual_command,
            term_type=term_type,
            encoding="utf-8",
            errors="replace",
        )
        self._active_process = proc
        self._active_use_pty = use_pty

        cancelled = False

        async def _pump_stream(stream: Any, buf: LineBufferedRedactor) -> None:
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    break
                buf.feed(chunk)
            buf.flush()

        async def _watch_cancel() -> None:
            nonlocal cancelled
            if cancel_event is None:
                return
            await cancel_event.wait()
            cancelled = True
            await self.cancel_active_command()

        watcher_task = (
            asyncio.create_task(_watch_cancel()) if cancel_event is not None else None
        )
        try:
            if stdin_payload is not None and proc.stdin is not None:
                proc.stdin.write(stdin_payload)
                proc.stdin.write_eof()

            await asyncio.wait_for(
                asyncio.gather(
                    _pump_stream(proc.stdout, out_buf),
                    _pump_stream(proc.stderr, err_buf),
                    proc.wait(),
                ),
                timeout=timeout or self._command_timeout,
            )
        except TimeoutError:
            await self.cancel_active_command()
            raise
        finally:
            self._active_process = None
            self._active_use_pty = False
            if watcher_task is not None:
                watcher_task.cancel()
                try:
                    await watcher_task
                except asyncio.CancelledError:
                    pass

        exit_status = proc.exit_status if proc.exit_status is not None else -1
        result = CommandResult(
            exit_status=exit_status,
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            cancelled=cancelled,
        )
        if check and cancelled:
            raise asyncio.CancelledError("Remote command cancelled by user.")
        if check and not cancelled and exit_status != 0:
            raise RemoteCommandError(exit_status, result.stderr or result.stdout)
        return result

    async def upload_file(
        self,
        local_path: Path,
        remote_path: str,
        mode: int = POSIX_FILE_MODE,
    ) -> None:
        """Upload a local file via SFTP and enforce POSIX permissions."""
        conn = self._require_conn()
        async with conn.start_sftp_client() as sftp:
            await sftp.put(str(local_path), remote_path)
            await sftp.chmod(remote_path, mode)

    async def upload_bytes(
        self,
        content: bytes,
        remote_path: str,
        mode: int = POSIX_FILE_MODE,
    ) -> None:
        """Write raw bytes to a remote file via SFTP with strict POSIX permissions."""
        conn = self._require_conn()
        async with conn.start_sftp_client() as sftp:
            async with sftp.open(remote_path, "wb") as remote_file:
                await remote_file.write(content)
            await sftp.chmod(remote_path, mode)
