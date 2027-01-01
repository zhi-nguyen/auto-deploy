"""Dry-run command & template preview builder (always redacted)."""

from __future__ import annotations

import posixpath

from app.core.constants import (
    COMPOSE_FILENAMES,
    CURRENT_SYMLINK_NAME,
    DEPLOY_MODE_DOCKER,
    ENV_FILENAME,
    RELEASES_DIR_NAME,
    SHARED_DIR_NAME,
    SOURCE_TYPE_GIT,
    STACK_DOCKERFILE,
    STACK_STATIC,
    STACK_VITE_SPA,
)
from app.core.redactor import SecretRedactor
from app.core.security import parse_env_secrets, quote_arg
from app.models.job import DeployRequest
from app.models.project import DryRunResponse
from app.services.template_gen import (
    generate_compose_yaml,
    generate_dockerfile,
    generate_nginx_proxy_snippet,
    generate_nginx_site_config,
    nginx_snippet_path,
)


def build_dry_run_preview(request: DeployRequest) -> DryRunResponse:
    """Build a redacted list of commands and generated templates without touching the VPS."""
    vps = request.vps
    cfg = request.deploy
    cfg.validate_source_requirements()

    redactor = SecretRedactor(
        [
            *vps.secret_values(),
            *cfg.secret_values(),
            *parse_env_secrets(cfg.env_content),
        ]
    )

    commands: list[str] = []
    warnings: list[str] = []
    templates: dict[str, str] = {}

    release_dir = posixpath.join(vps.vps_path, RELEASES_DIR_NAME, "<TIMESTAMP>")
    shared_dir = posixpath.join(vps.vps_path, SHARED_DIR_NAME)
    current_link = posixpath.join(vps.vps_path, CURRENT_SYMLINK_NAME)
    shared_env = posixpath.join(shared_dir, ".env")

    if cfg.auto_install_docker and cfg.deploy_mode == DEPLOY_MODE_DOCKER:
        commands.append("# [Auto-install Docker if missing]")
        commands.append("apt-get update && apt-get install -y ca-certificates curl gnupg")
        commands.append("apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin")
        if vps.vps_user != "root":
            commands.append(f"usermod -aG docker {quote_arg(vps.vps_user)} && <reconnect SSH>")

    if cfg.local_build_enabled and cfg.build_command.strip():
        commands.append(f"# [LOCAL Windows] Run build in {cfg.local_path}: {cfg.build_command}")

    commands.append(
        f"mkdir -p {quote_arg(posixpath.dirname(release_dir))} {quote_arg(shared_dir)} {quote_arg(release_dir)}"
    )

    if cfg.source_type == SOURCE_TYPE_GIT and cfg.git_repo_url:
        commands.append(
            f"git clone --depth 1 --branch {quote_arg(cfg.git_branch)} "
            f"{quote_arg(cfg.git_repo_url)} {quote_arg(release_dir)}"
        )
        if cfg.git_token:
            commands.append("# HTTPS token injected via ephemeral GIT_ASKPASS (never saved in .git/config)")
    else:
        commands.append(f"# Package local folder '{cfg.local_path}' (LF + POSIX modes) -> SFTP upload -> tar -xzf")

    if cfg.env_content.strip():
        commands.append(f"# Write shared/.env (chmod 600, values redacted) -> {shared_env}")

    if cfg.shared_items:
        commands.append(
            f"# Symlink shared items ({', '.join(cfg.shared_items)}) into {release_dir}"
        )

    if cfg.deploy_mode == DEPLOY_MODE_DOCKER:
        include_env = bool(cfg.env_content.strip()) or (ENV_FILENAME in cfg.shared_items)
        env_flag = f"--env-file {quote_arg(shared_env)} " if include_env else ""
        if cfg.generate_docker_templates:
            if cfg.extra_dockerfiles:
                for rel_df, df_body in cfg.extra_dockerfiles.items():
                    templates[rel_df] = df_body
            else:
                df = cfg.custom_dockerfile or generate_dockerfile(
                    cfg.stack_id, cfg.app_port, cfg.build_command, cfg.start_command
                )
                templates["Dockerfile"] = df
            cp = cfg.custom_compose or generate_compose_yaml(
                cfg.service_name,
                cfg.app_port,
                cfg.shared_items,
                vps_shared_dir="../../shared",
                container_port=80 if cfg.stack_id in {STACK_STATIC, STACK_VITE_SPA} else cfg.app_port,
                bind_loopback=True,
                include_env_file=include_env,
            )
            templates["compose.yaml"] = cp
            commands.append(f"# Upload generated Dockerfile(s) & compose.yaml (bound to 127.0.0.1:{cfg.app_port})")
            compose_name = cfg.compose_file or COMPOSE_FILENAMES[0]
            commands.append(
                f"cd {quote_arg(release_dir)} && docker compose -p {quote_arg(cfg.service_name)} "
                f"{env_flag}-f {quote_arg(compose_name)} up -d --build --remove-orphans"
            )
        elif cfg.stack_id == STACK_DOCKERFILE and not cfg.compose_file:
            commands.append(
                f"cd {quote_arg(release_dir)} && docker build -t {quote_arg(cfg.service_name + ':latest')} . && "
                f"docker rm -f {quote_arg(cfg.service_name)} && "
                f"docker run -d --name {quote_arg(cfg.service_name)} --restart unless-stopped "
                f"{env_flag}-p 127.0.0.1:{cfg.app_port}:{cfg.app_port} {quote_arg(cfg.service_name + ':latest')}"
            )
        else:
            compose_name = cfg.compose_file or COMPOSE_FILENAMES[0]
            commands.append(
                f"cd {quote_arg(release_dir)} && docker compose -p {quote_arg(cfg.service_name)} "
                f"{env_flag}-f {quote_arg(compose_name)} up -d --build --remove-orphans"
            )
    else:
        if cfg.install_command.strip() and not cfg.local_build_enabled:
            commands.append(f"cd {quote_arg(release_dir)} && {cfg.install_command}")
            warnings.append("Custom install_command runs as shell script on VPS — review carefully.")
        if cfg.build_command.strip() and not cfg.local_build_enabled:
            commands.append(f"cd {quote_arg(release_dir)} && {cfg.build_command}")
            warnings.append("Custom build_command runs as shell script on VPS — review carefully.")
        commands.append(f"ln -sfn {quote_arg(release_dir)} {quote_arg(current_link)}")
        if cfg.start_command.strip() and cfg.stack_id not in {STACK_STATIC, STACK_VITE_SPA}:
            commands.append(
                f"# Start '{cfg.service_name}' via systemd unit (or setsid + pidfile, sourcing shared/.env): {cfg.start_command}"
            )

    if cfg.healthcheck_enabled and (
        cfg.deploy_mode == DEPLOY_MODE_DOCKER or cfg.stack_id not in {STACK_STATIC, STACK_VITE_SPA}
    ):
        commands.append(f"curl -fsS http://127.0.0.1:{cfg.app_port}{cfg.healthcheck_path}")

    if cfg.nginx_enabled and cfg.domain:
        snip = nginx_snippet_path(cfg.domain)
        is_static = (cfg.deploy_mode != DEPLOY_MODE_DOCKER) and (
            cfg.stack_id in {STACK_STATIC, STACK_VITE_SPA}
        )
        static_root = (
            current_link
            if (cfg.local_build_enabled or cfg.stack_id == STACK_STATIC)
            else posixpath.join(current_link, "dist")
        )
        templates[snip] = generate_nginx_proxy_snippet(
            cfg.app_port, is_static=is_static, static_root=static_root
        )
        templates[f"/etc/nginx/sites-available/{cfg.domain}"] = generate_nginx_site_config(
            cfg.domain, snip
        )
        commands.append(f"# Update Nginx snippet {snip} (preserves existing Certbot SSL blocks!)")
        commands.append("nginx -t && systemctl reload nginx")
        if cfg.ssl_enabled and cfg.ssl_email:
            commands.append(
                f"certbot --nginx --non-interactive --agree-tos --redirect "
                f"-m {quote_arg(cfg.ssl_email)} -d {quote_arg(cfg.domain)}"
            )

    if cfg.prune_enabled:
        commands.append(f"# Prune old releases under {vps.vps_path}/releases (keep newest N, protect current)")
    if cfg.prune_docker_images and cfg.deploy_mode == DEPLOY_MODE_DOCKER:
        commands.append("docker image prune -f")

    safe_commands = [redactor.redact(cmd) for cmd in commands]
    return DryRunResponse(
        commands=safe_commands,
        warnings=warnings,
        generated_templates=templates,
    )
