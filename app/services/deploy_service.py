"""Phase 2 deployment pipeline orchestrator (Git/Local, Docker auto-install, Nginx/SSL, prune)."""

from __future__ import annotations

import asyncio
import posixpath
import tempfile
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import AppSettings
from app.core.constants import (
    COMPOSE_FILENAMES,
    DEPLOY_MODE_DOCKER,
    JOB_STATUS_CANCELLED,
    JOB_STATUS_FAILED,
    JOB_STATUS_PENDING,
    JOB_STATUS_RUNNING,
    JOB_STATUS_SUCCESS,
    LOG_LEVEL_ERROR,
    LOG_LEVEL_INFO,
    LOG_LEVEL_SUCCESS,
    LOG_LEVEL_WARN,
    MAX_JOB_LOG_EVENTS,
    POSIX_ENV_FILE_MODE,
    POSIX_FILE_MODE,
    SOURCE_TYPE_GIT,
    STACK_DOCKER_COMPOSE,
    STACK_DOCKERFILE,
    STACK_STATIC,
    STACK_VITE_SPA,
    STEP_STATUS_CANCELLED,
    STEP_STATUS_FAILED,
    STEP_STATUS_PENDING,
    STEP_STATUS_RUNNING,
    STEP_STATUS_SKIPPED,
    STEP_STATUS_SUCCESS,
)
from app.core.logger import get_logger
from app.core.redactor import SecretRedactor
from app.core.security import parse_env_secrets, quote_arg
from app.infra.docker_ops import (
    deploy_docker_compose,
    deploy_dockerfile,
    install_docker_if_missing,
    prune_docker_images,
)
from app.infra.git_ops import clone_git_release
from app.infra.known_hosts import KnownHostsManager
from app.infra.native_ops import (
    cleanup_failed_release,
    link_shared_items,
    prepare_native_directories,
    prune_old_releases,
    run_http_healthcheck,
    switch_current_symlink,
    write_shared_env,
)
from app.infra.os_adapters.debian_ubuntu import DebianUbuntuAdapter, resolve_os_adapter
from app.infra.proxy_ops import configure_nginx_site, issue_certbot_ssl
from app.infra.ssh_client import AsyncSSHClient, HostKeyVerificationError, RemoteCommandError
from app.infra.vps_inspector import inspect_vps
from app.models.job import DeployJobState, DeployRequest, LogEvent, StepProgress
from app.services.history_service import HistoryService
from app.services.local_builder import run_local_static_build
from app.services.lock_manager import DeployLockConflictError, TargetLockManager
from app.services.packager import create_project_archive
from app.services.template_gen import generate_compose_yaml, generate_dockerfile

logger = get_logger(__name__)

_PIPELINE_STEPS: tuple[tuple[str, str], ...] = (
    ("precheck", "Pre-check VPS & Docker"),
    ("package", "Đóng gói / Build local"),
    ("prepare", "Chuẩn bị releases/ & shared/"),
    ("upload", "Upload hoặc Git Clone"),
    ("env", "Ghi shared/.env (chmod 600)"),
    ("build_start", "Build & khởi chạy ứng dụng"),
    ("healthcheck", "Healthcheck cơ bản"),
    ("nginx_ssl", "Nginx & Certbot SSL"),
    ("prune", "Dọn release cũ / Docker prune"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _build_release_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")


class _JobRuntime:
    def __init__(self, state: DeployJobState, redactor: SecretRedactor) -> None:
        self.state = state
        self.redactor = redactor
        self.cancel_event = asyncio.Event()
        self.task: asyncio.Task[None] | None = None
        self.logs: deque[LogEvent] = deque(maxlen=MAX_JOB_LOG_EVENTS)
        self.subscribers: set[asyncio.Queue[LogEvent]] = set()

    def set_step(self, key: str, status: str, detail: str = "") -> None:
        for step in self.state.steps:
            if step.key == key:
                step.status = status
                if detail:
                    step.detail = detail
                return

    def emit(self, level: str, step: str, message: str) -> None:
        safe_message = self.redactor.redact(message)
        event = LogEvent(
            job_id=self.state.job_id,
            timestamp=_utc_now_iso(),
            level=level,
            step=step,
            message=safe_message,
        )
        self.logs.append(event)
        for queue in list(self.subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass


class DeployService:
    """Manages active/recent deploy jobs, WebSocket subscribers, and target locks."""

    def __init__(
        self,
        settings: AppSettings,
        known_hosts: KnownHostsManager,
        history_service: HistoryService | None = None,
    ) -> None:
        self._settings = settings
        self._known_hosts = known_hosts
        self._history = history_service
        self._locks = TargetLockManager()
        self._jobs: dict[str, _JobRuntime] = {}

    def get_job_state(self, job_id: str) -> DeployJobState | None:
        runtime = self._jobs.get(job_id)
        return runtime.state if runtime else None

    def get_job_logs(self, job_id: str) -> list[LogEvent]:
        runtime = self._jobs.get(job_id)
        return list(runtime.logs) if runtime else []

    def subscribe(self, job_id: str) -> asyncio.Queue[LogEvent] | None:
        runtime = self._jobs.get(job_id)
        if runtime is None:
            return None
        queue: asyncio.Queue[LogEvent] = asyncio.Queue(maxsize=500)
        runtime.subscribers.add(queue)
        return queue

    def unsubscribe(self, job_id: str, queue: asyncio.Queue[LogEvent]) -> None:
        runtime = self._jobs.get(job_id)
        if runtime is not None:
            runtime.subscribers.discard(queue)

    async def start_deploy(self, request: DeployRequest) -> DeployJobState:
        request.deploy.validate_source_requirements()
        job_id = uuid.uuid4().hex[:12]
        target_key = request.vps.lock_key()
        await self._locks.acquire(target_key, job_id)

        secrets = [
            *request.vps.secret_values(),
            *request.deploy.secret_values(),
            *parse_env_secrets(request.deploy.env_content),
        ]
        redactor = SecretRedactor(secrets)
        release_id = _build_release_id()
        state = DeployJobState(
            job_id=job_id,
            status=JOB_STATUS_PENDING,
            vps_host=request.vps.vps_host,
            vps_path=request.vps.vps_path,
            release_id=release_id,
            created_at=_utc_now_iso(),
            steps=[StepProgress(key=k, label=lbl, status=STEP_STATUS_PENDING) for k, lbl in _PIPELINE_STEPS],
        )
        runtime = _JobRuntime(state, redactor)
        self._jobs[job_id] = runtime
        runtime.task = asyncio.create_task(self._run_pipeline(runtime, request, target_key))
        return state

    async def cancel_deploy(self, job_id: str) -> DeployJobState | None:
        runtime = self._jobs.get(job_id)
        if runtime is None:
            return None
        runtime.cancel_event.set()
        runtime.emit(LOG_LEVEL_WARN, "cancel", "Cancellation requested — stopping remote process...")
        return runtime.state

    async def _run_pipeline(
        self,
        runtime: _JobRuntime,
        request: DeployRequest,
        target_key: tuple[str, str],
    ) -> None:
        state = runtime.state
        state.status = JOB_STATUS_RUNNING
        vps = request.vps
        cfg = request.deploy
        current_step = "precheck"
        release_dir_created: str | None = None
        switched_symlink = False
        adapter = DebianUbuntuAdapter()

        try:
            async with AsyncSSHClient(
                vps,
                self._known_hosts,
                redactor=runtime.redactor,
                connect_timeout=self._settings.ssh_connect_timeout_seconds,
                command_timeout=self._settings.ssh_command_timeout_seconds,
                keepalive_interval=self._settings.ssh_keepalive_interval_seconds,
            ) as ssh:
                # Step 1: Pre-check & optional Docker auto-install
                current_step = "precheck"
                runtime.set_step(current_step, STEP_STATUS_RUNNING)
                runtime.emit(LOG_LEVEL_INFO, current_step, f"Inspecting {vps.vps_host}:{vps.vps_port}...")
                check = await inspect_vps(ssh, vps)
                adapter = resolve_os_adapter(check.os_id, check.os_family) or DebianUbuntuAdapter()
                state.warnings.extend(check.warnings)
                for w in check.warnings:
                    runtime.emit(LOG_LEVEL_WARN, current_step, w)
                runtime.emit(
                    LOG_LEVEL_INFO,
                    current_step,
                    f"OS={check.os_pretty_name} | RAM={check.ram_total_mb}MB | Swap={check.swap_total_mb}MB | DiskFree={check.disk_free_mb}MB",
                )
                if cfg.deploy_mode == DEPLOY_MODE_DOCKER and not check.tools.docker:
                    if not cfg.auto_install_docker:
                        raise RuntimeError(
                            "Docker is not installed on the target VPS. "
                            "Enable 'Tự động cài đặt Docker' or switch to Native mode."
                        )
                    installed = await install_docker_if_missing(
                        ssh,
                        adapter,
                        vps.vps_user,
                        cancel_event=runtime.cancel_event,
                        on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                    )
                    if installed and vps.vps_user != "root":
                        # Group membership changes only take effect in a new SSH session.
                        await ssh.reconnect()
                runtime.set_step(current_step, STEP_STATUS_SUCCESS)

                # Step 2: Package local folder (or skip for Git source)
                current_step = "package"
                with tempfile.TemporaryDirectory(prefix="auto_deploy_") as tmp_dir:
                    archive_file: Path | None = None
                    if cfg.source_type == SOURCE_TYPE_GIT:
                        runtime.set_step(current_step, STEP_STATUS_SKIPPED, "Using Git repository")
                    else:
                        runtime.set_step(current_step, STEP_STATUS_RUNNING)
                        source_to_pack = cfg.local_path
                        if cfg.local_build_enabled and cfg.build_command.strip():
                            built_dir = await run_local_static_build(
                                cfg.local_path,
                                cfg.build_command,
                                cfg.local_build_output_dir,
                                on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                            )
                            source_to_pack = str(built_dir)
                        archive_file = Path(tmp_dir) / f"release_{state.release_id}.tar.gz"
                        pkg = await asyncio.to_thread(
                            create_project_archive,
                            source_to_pack,
                            archive_file,
                        )
                        runtime.emit(
                            LOG_LEVEL_INFO,
                            current_step,
                            f"Packaged {pkg.file_count} files ({pkg.skipped_count} skipped, {pkg.size_bytes // 1024} KB).",
                        )
                        runtime.set_step(current_step, STEP_STATUS_SUCCESS)

                    # Step 3: Prepare releases/ & shared/
                    current_step = "prepare"
                    runtime.set_step(current_step, STEP_STATUS_RUNNING)
                    paths = await prepare_native_directories(
                        ssh,
                        vps.vps_path,
                        state.release_id,
                        cfg.shared_items,
                        cancel_event=runtime.cancel_event,
                        on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                    )
                    release_dir_created = paths["release_dir"]
                    runtime.set_step(current_step, STEP_STATUS_SUCCESS)

                    # Step 4: Upload archive OR Git clone
                    current_step = "upload"
                    runtime.set_step(current_step, STEP_STATUS_RUNNING)
                    if cfg.source_type == SOURCE_TYPE_GIT and cfg.git_repo_url:
                        runtime.emit(LOG_LEVEL_INFO, current_step, f"Cloning {cfg.git_repo_url} ({cfg.git_branch})...")
                        await clone_git_release(
                            ssh,
                            adapter,
                            cfg.git_repo_url,
                            cfg.git_branch,
                            paths["release_dir"],
                            deploy_key_content=cfg.git_deploy_key_content,
                            git_token=cfg.git_token,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    else:
                        assert archive_file is not None
                        remote_archive = posixpath.join(paths["release_dir"], ".upload_release.tar.gz")
                        runtime.emit(LOG_LEVEL_INFO, current_step, f"Uploading archive to {paths['release_dir']}...")
                        await ssh.upload_file(archive_file, remote_archive, mode=POSIX_ENV_FILE_MODE)
                        extract_cmd = (
                            f"tar -xzf {quote_arg(remote_archive)} -C {quote_arg(paths['release_dir'])} "
                            f"&& rm -f {quote_arg(remote_archive)}"
                        )
                        await ssh.run_command(
                            extract_cmd,
                            on_stdout=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                            on_stderr=lambda line: runtime.emit(LOG_LEVEL_WARN, current_step, line),
                            cancel_event=runtime.cancel_event,
                            check=True,
                        )
                    runtime.set_step(current_step, STEP_STATUS_SUCCESS)

                if runtime.cancel_event.is_set():
                    raise asyncio.CancelledError("Deploy cancelled after upload.")

                # Step 5: Write shared/.env (chmod 600) & link shared items
                current_step = "env"
                runtime.set_step(current_step, STEP_STATUS_RUNNING)
                env_file_for_docker: str | None = None
                if cfg.env_content.strip():
                    await write_shared_env(ssh, paths["shared_env"], cfg.env_content)
                    runtime.emit(LOG_LEVEL_INFO, current_step, "Wrote shared/.env (mode 0600, values redacted).")
                    env_file_for_docker = paths["shared_env"]
                elif ".env" in cfg.shared_items:
                    env_file_for_docker = paths["shared_env"]
                await link_shared_items(
                    ssh,
                    vps.vps_path,
                    paths["release_dir"],
                    paths["shared_dir"],
                    cfg.shared_items,
                    cancel_event=runtime.cancel_event,
                    on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                )
                runtime.set_step(current_step, STEP_STATUS_SUCCESS)

                # Step 6: Build & start (including optional generated Dockerfile/compose.yaml)
                current_step = "build_start"
                runtime.set_step(current_step, STEP_STATUS_RUNNING)
                if cfg.deploy_mode == DEPLOY_MODE_DOCKER:
                    compose_name = cfg.compose_file or COMPOSE_FILENAMES[0]
                    if cfg.generate_docker_templates:
                        df_content = cfg.custom_dockerfile or generate_dockerfile(
                            cfg.stack_id, cfg.app_port, cfg.build_command, cfg.start_command
                        )
                        cp_content = cfg.custom_compose or generate_compose_yaml(
                            cfg.service_name,
                            cfg.app_port,
                            cfg.shared_items,
                            vps_shared_dir="../../shared",
                            container_port=80 if cfg.stack_id in {STACK_STATIC, STACK_VITE_SPA} else cfg.app_port,
                            bind_loopback=True,
                        )
                        await ssh.upload_bytes(
                            df_content.encode("utf-8"),
                            posixpath.join(paths["release_dir"], "Dockerfile"),
                            mode=POSIX_FILE_MODE,
                        )
                        await ssh.upload_bytes(
                            cp_content.encode("utf-8"),
                            posixpath.join(paths["release_dir"], compose_name),
                            mode=POSIX_FILE_MODE,
                        )
                        runtime.emit(
                            LOG_LEVEL_INFO,
                            current_step,
                            f"Uploaded generated Dockerfile & {compose_name} (127.0.0.1 loopback binding).",
                        )
                        await deploy_docker_compose(
                            ssh,
                            paths["release_dir"],
                            compose_name,
                            env_file_for_docker,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    elif cfg.stack_id == STACK_DOCKER_COMPOSE or (
                        cfg.compose_file and cfg.compose_file in COMPOSE_FILENAMES
                    ):
                        await deploy_docker_compose(
                            ssh,
                            paths["release_dir"],
                            compose_name,
                            env_file_for_docker,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    elif cfg.stack_id == STACK_DOCKERFILE:
                        await deploy_dockerfile(
                            ssh,
                            paths["release_dir"],
                            cfg.service_name,
                            cfg.app_port,
                            env_file_for_docker,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    else:
                        raise RuntimeError(
                            "Docker mode requires an existing compose.yaml/Dockerfile or enable 'Tự sinh Dockerfile/compose.yaml'."
                        )
                    await switch_current_symlink(
                        ssh,
                        paths["release_dir"],
                        paths["current_link"],
                        cancel_event=runtime.cancel_event,
                    )
                    switched_symlink = True
                else:
                    if not cfg.local_build_enabled:
                        if cfg.install_command.strip():
                            runtime.emit(LOG_LEVEL_INFO, current_step, "Running install command...")
                            await ssh.run_command(
                                f"cd {quote_arg(paths['release_dir'])} && {cfg.install_command}",
                                on_stdout=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                                on_stderr=lambda line: runtime.emit(LOG_LEVEL_WARN, current_step, line),
                                cancel_event=runtime.cancel_event,
                                check=True,
                            )
                        if cfg.build_command.strip():
                            runtime.emit(LOG_LEVEL_INFO, current_step, "Running build command...")
                            await ssh.run_command(
                                f"cd {quote_arg(paths['release_dir'])} && {cfg.build_command}",
                                on_stdout=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                                on_stderr=lambda line: runtime.emit(LOG_LEVEL_WARN, current_step, line),
                                cancel_event=runtime.cancel_event,
                                check=True,
                            )
                    await switch_current_symlink(
                        ssh,
                        paths["release_dir"],
                        paths["current_link"],
                        cancel_event=runtime.cancel_event,
                    )
                    switched_symlink = True
                    if cfg.start_command.strip() and cfg.stack_id not in {STACK_STATIC, STACK_VITE_SPA}:
                        runtime.emit(LOG_LEVEL_INFO, current_step, "Starting application process...")
                        log_file = posixpath.join(paths["shared_dir"], "logs", f"{cfg.service_name}.log")
                        start_cmd = (
                            f"mkdir -p {quote_arg(posixpath.dirname(log_file))} && "
                            f"cd {quote_arg(paths['current_link'])} && "
                            f"nohup bash -lc {quote_arg(cfg.start_command)} >> {quote_arg(log_file)} 2>&1 < /dev/null &"
                        )
                        await ssh.run_command(
                            start_cmd,
                            on_stdout=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                            on_stderr=lambda line: runtime.emit(LOG_LEVEL_WARN, current_step, line),
                            cancel_event=runtime.cancel_event,
                            check=True,
                        )
                runtime.set_step(current_step, STEP_STATUS_SUCCESS)

                # Step 7: Healthcheck
                current_step = "healthcheck"
                if cfg.healthcheck_enabled and cfg.stack_id not in {STACK_STATIC, STACK_VITE_SPA}:
                    runtime.set_step(current_step, STEP_STATUS_RUNNING)
                    healthy = await run_http_healthcheck(
                        ssh,
                        cfg.app_port,
                        cfg.healthcheck_path,
                        timeout_seconds=self._settings.healthcheck_timeout_seconds,
                        interval_seconds=self._settings.healthcheck_interval_seconds,
                        cancel_event=runtime.cancel_event,
                        on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                    )
                    if not healthy:
                        raise RuntimeError(
                            f"Healthcheck failed on 127.0.0.1:{cfg.app_port}{cfg.healthcheck_path}."
                        )
                    runtime.set_step(current_step, STEP_STATUS_SUCCESS)
                else:
                    runtime.set_step(current_step, STEP_STATUS_SKIPPED, "Disabled or static site")

                # Step 8: Idempotent Nginx reverse proxy & optional Certbot SSL
                current_step = "nginx_ssl"
                if cfg.nginx_enabled and cfg.domain:
                    runtime.set_step(current_step, STEP_STATUS_RUNNING)
                    is_static = cfg.stack_id in {STACK_STATIC, STACK_VITE_SPA}
                    static_root = (
                        paths["current_link"]
                        if (cfg.local_build_enabled or cfg.stack_id == STACK_STATIC)
                        else posixpath.join(paths["current_link"], "dist")
                    )
                    preserved_ssl = await configure_nginx_site(
                        ssh,
                        adapter,
                        cfg.domain,
                        cfg.app_port,
                        is_static=is_static,
                        static_root=static_root,
                        cancel_event=runtime.cancel_event,
                        on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                    )
                    if cfg.ssl_enabled and cfg.ssl_email and not preserved_ssl:
                        await issue_certbot_ssl(
                            ssh,
                            adapter,
                            cfg.domain,
                            cfg.ssl_email,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    runtime.set_step(current_step, STEP_STATUS_SUCCESS)
                else:
                    runtime.set_step(current_step, STEP_STATUS_SKIPPED, "Disabled")

                # Step 9: Retention / Pruning
                current_step = "prune"
                if cfg.prune_enabled or (cfg.prune_docker_images and cfg.deploy_mode == DEPLOY_MODE_DOCKER):
                    runtime.set_step(current_step, STEP_STATUS_RUNNING)
                    if cfg.prune_enabled:
                        await prune_old_releases(
                            ssh,
                            vps.vps_path,
                            self._settings.max_releases_to_keep,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    if cfg.prune_docker_images and cfg.deploy_mode == DEPLOY_MODE_DOCKER:
                        await prune_docker_images(
                            ssh,
                            cancel_event=runtime.cancel_event,
                            on_log=lambda line: runtime.emit(LOG_LEVEL_INFO, current_step, line),
                        )
                    runtime.set_step(current_step, STEP_STATUS_SUCCESS)
                else:
                    runtime.set_step(current_step, STEP_STATUS_SKIPPED, "Disabled")

                state.status = JOB_STATUS_SUCCESS
                runtime.emit(LOG_LEVEL_SUCCESS, "done", f"Deploy completed (release {state.release_id}).")

        except asyncio.CancelledError as exc:
            runtime.set_step(current_step, STEP_STATUS_CANCELLED, str(exc))
            state.status = JOB_STATUS_CANCELLED
            state.error = "Deploy was cancelled by user."
            runtime.emit(LOG_LEVEL_WARN, current_step, state.error)
            await self._try_cleanup_incomplete(vps, release_dir_created, switched_symlink, runtime)
        except HostKeyVerificationError as exc:
            runtime.set_step(current_step, STEP_STATUS_FAILED, exc.info.message)
            state.status = JOB_STATUS_FAILED
            state.error = exc.info.message
            runtime.emit(LOG_LEVEL_ERROR, current_step, exc.info.message)
        except (RemoteCommandError, RuntimeError, FileNotFoundError, OSError, TimeoutError, ValueError) as exc:
            msg = runtime.redactor.redact(str(exc))
            if runtime.cancel_event.is_set():
                runtime.set_step(current_step, STEP_STATUS_CANCELLED, "Cancelled")
                state.status = JOB_STATUS_CANCELLED
                state.error = "Deploy was cancelled by user."
                runtime.emit(LOG_LEVEL_WARN, current_step, state.error)
            else:
                runtime.set_step(current_step, STEP_STATUS_FAILED, msg)
                state.status = JOB_STATUS_FAILED
                state.error = msg
                runtime.emit(LOG_LEVEL_ERROR, current_step, msg)
            await self._try_cleanup_incomplete(vps, release_dir_created, switched_symlink, runtime)
        except Exception as exc:  # pragma: no cover - defensive boundary
            logger.exception("Unexpected error during deploy job %s", state.job_id)
            safe_msg = "Unexpected internal deploy error. Check local server logs."
            runtime.set_step(current_step, STEP_STATUS_FAILED, safe_msg)
            state.status = JOB_STATUS_FAILED
            state.error = safe_msg
            runtime.emit(LOG_LEVEL_ERROR, current_step, f"{safe_msg} ({type(exc).__name__})")
        finally:
            state.finished_at = _utc_now_iso()
            if self._history is not None:
                try:
                    self._history.record_job(
                        state,
                        list(runtime.logs),
                        stack_id=cfg.stack_id,
                        service_name=cfg.service_name,
                        deploy_mode=cfg.deploy_mode,
                    )
                except Exception:
                    logger.warning("Failed to persist deploy history for job %s", state.job_id)
            await self._locks.release(target_key, state.job_id)

    async def _try_cleanup_incomplete(
        self,
        vps: object,
        release_dir: str | None,
        switched_symlink: bool,
        runtime: _JobRuntime,
    ) -> None:
        if not release_dir or switched_symlink:
            return
        try:
            async with AsyncSSHClient(
                vps,  # type: ignore[arg-type]
                self._known_hosts,
                redactor=runtime.redactor,
                connect_timeout=self._settings.ssh_connect_timeout_seconds,
            ) as ssh:
                await cleanup_failed_release(ssh, vps.vps_path, release_dir)  # type: ignore[attr-defined]
                runtime.emit(LOG_LEVEL_INFO, "cleanup", f"Removed incomplete release directory {release_dir}.")
        except Exception:
            runtime.emit(LOG_LEVEL_WARN, "cleanup", "Could not clean up incomplete release directory.")


__all__ = ["DeployLockConflictError", "DeployService"]
