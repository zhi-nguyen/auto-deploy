"""Deployment template generator: Dockerfile, compose.yaml (127.0.0.1), systemd, Nginx."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex

from app.core.constants import (
    DOCKER_INTERNAL_BIND_HOST,
    ENV_FILENAME,
    MAX_NGINX_SNIPPET_DOMAIN_LEN,
    NGINX_SNIPPETS_DIR,
    STACK_NEXTJS,
    STACK_NODE_BACKEND,
    STACK_PYTHON_DJANGO,
    STACK_PYTHON_FASTAPI,
    STACK_PYTHON_FLASK,
    STACK_PYTHON_GENERIC,
    STACK_STATIC,
    STACK_VITE_SPA,
)
from app.core.security import (
    SecurityValidationError,
    validate_domain,
    validate_service_name,
    validate_shared_relpath,
)

_SHELL_META_RE = re.compile(r"(&&|\|\||[|;<>`$])")


def _normalize_container_command(command: str) -> str:
    """Adapt native loopback-bound commands so Docker port publishing can reach the app."""
    cleaned = command.replace(".venv/bin/", "").strip()
    cleaned = re.sub(
        r"(--host(?:=|\s+))(?:127\.0\.0\.1|localhost)\b",
        rf"\g<1>{DOCKER_INTERNAL_BIND_HOST}",
        cleaned,
    )
    cleaned = re.sub(
        r"(--bind(?:=|\s+))(?:127\.0\.0\.1|localhost):",
        rf"\g<1>{DOCKER_INTERNAL_BIND_HOST}:",
        cleaned,
    )
    return cleaned


def _split_cmd_to_exec_json(command: str) -> str:
    stripped = command.strip()
    if not stripped:
        return json.dumps(["sh", "-c", "echo No start command configured"])
    if _SHELL_META_RE.search(stripped):
        return json.dumps(["sh", "-c", stripped])
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        return json.dumps(["sh", "-c", stripped])
    if not tokens:
        return json.dumps(["sh", "-c", "echo No start command configured"])
    return json.dumps(tokens)


def _node_install_lines(package_manager: str) -> str:
    pm = package_manager.lower().strip()
    if pm == "pnpm":
        return (
            "COPY package.json pnpm-lock.yaml* ./\n"
            "RUN corepack enable && (pnpm install --frozen-lockfile || pnpm install)\n"
        )
    if pm == "yarn":
        return (
            "COPY package.json yarn.lock* ./\n"
            "RUN corepack enable && (yarn install --frozen-lockfile || yarn install)\n"
        )
    return (
        "COPY package*.json ./\n"
        "RUN npm ci || npm install\n"
    )


def generate_dockerfile(
    stack_id: str,
    app_port: int,
    build_command: str = "",
    start_command: str = "",
    *,
    has_requirements_txt: bool = True,
    package_manager: str = "npm",
) -> str:
    """Generate a hardened, slim Dockerfile suited to the detected stack."""
    port = int(app_port)

    if stack_id in {STACK_PYTHON_FASTAPI, STACK_PYTHON_DJANGO, STACK_PYTHON_FLASK, STACK_PYTHON_GENERIC}:
        default_start = {
            STACK_PYTHON_DJANGO: f"gunicorn config.wsgi:application --bind {DOCKER_INTERNAL_BIND_HOST}:{port}",
            STACK_PYTHON_FLASK: f"gunicorn app:app --bind {DOCKER_INTERNAL_BIND_HOST}:{port}",
            STACK_PYTHON_GENERIC: "python main.py",
        }.get(stack_id, f"uvicorn app.main:app --host {DOCKER_INTERNAL_BIND_HOST} --port {port}")
        cmd_str = _normalize_container_command(start_command or default_start)
        build_norm = _normalize_container_command(build_command) if build_command.strip() else ""
        extra_build = f"RUN {build_norm}\n" if build_norm else ""
        if has_requirements_txt:
            dep_install = (
                "COPY requirements.txt ./\n"
                "RUN pip install --no-cache-dir --prefix=/install -r requirements.txt\n\n"
            )
        else:
            dep_install = (
                "COPY . .\n"
                "RUN pip install --no-cache-dir --prefix=/install .\n\n"
            )
        return (
            "FROM python:3.11-slim AS builder\n"
            "WORKDIR /app\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
            f"{dep_install}"
            "FROM python:3.11-slim\n"
            "WORKDIR /app\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
            "RUN useradd --create-home --shell /bin/bash appuser && chown appuser:appuser /app\n"
            "COPY --from=builder /install /usr/local\n"
            "COPY --chown=appuser:appuser . .\n"
            "USER appuser\n"
            f"{extra_build}"
            f"EXPOSE {port}\n"
            f"CMD {_split_cmd_to_exec_json(cmd_str)}\n"
        )

    if stack_id in {STACK_VITE_SPA, STACK_STATIC}:
        if stack_id == STACK_STATIC:
            return (
                "FROM nginx:1.27-alpine\n"
                "COPY . /usr/share/nginx/html\n"
                "EXPOSE 80\n"
                'CMD ["nginx", "-g", "daemon off;"]\n'
            )
        default_build = {"pnpm": "pnpm build", "yarn": "yarn build"}.get(
            package_manager.lower().strip(), "npm run build"
        )
        build = build_command.strip() or default_build
        return (
            "FROM node:20-alpine AS builder\n"
            "WORKDIR /app\n"
            f"{_node_install_lines(package_manager)}"
            "COPY . .\n"
            f"RUN {build}\n\n"
            "FROM nginx:1.27-alpine\n"
            "COPY --from=builder /app/dist /usr/share/nginx/html\n"
            "EXPOSE 80\n"
            'CMD ["nginx", "-g", "daemon off;"]\n'
        )

    if stack_id in {STACK_NEXTJS, STACK_NODE_BACKEND}:
        build_line = f"RUN {build_command.strip()}\n" if build_command.strip() else ""
        default_start = {"pnpm": "pnpm start", "yarn": "yarn start"}.get(
            package_manager.lower().strip(), "npm start"
        )
        cmd_str = start_command.strip() or default_start
        return (
            "FROM node:20-alpine AS builder\n"
            "WORKDIR /app\n"
            f"{_node_install_lines(package_manager)}"
            "COPY . .\n"
            f"{build_line}\n"
            "FROM node:20-alpine\n"
            "WORKDIR /app\n"
            "ENV NODE_ENV=production\n"
            "RUN addgroup -S appgroup && adduser -S appuser -G appgroup && chown appuser:appgroup /app\n"
            "COPY --from=builder --chown=appuser:appgroup /app .\n"
            "USER appuser\n"
            f"EXPOSE {port}\n"
            f"CMD {_split_cmd_to_exec_json(cmd_str)}\n"
        )

    cmd_str = start_command.strip() or "sh -c 'echo Configure CMD in Dockerfile'"
    return (
        "FROM ubuntu:24.04\n"
        "WORKDIR /app\n"
        "COPY . .\n"
        f"EXPOSE {port}\n"
        f"CMD {_split_cmd_to_exec_json(cmd_str)}\n"
    )


def generate_compose_yaml(
    service_name: str,
    app_port: int,
    shared_items: list[str],
    *,
    vps_shared_dir: str = "../shared",
    container_port: int | None = None,
    bind_loopback: bool = True,
    include_env_file: bool | None = None,
) -> str:
    """Generate compose.yaml binding 127.0.0.1 by default to avoid bypassing ufw."""
    safe_name = validate_service_name(service_name)
    c_port = int(container_port or app_port)
    h_port = int(app_port)
    host_prefix = "127.0.0.1:" if bind_loopback else ""

    normalized_items = [validate_shared_relpath(raw) for raw in shared_items if raw.strip()]
    has_env = ENV_FILENAME in normalized_items if include_env_file is None else include_env_file
    env_block = (
        f"    env_file:\n      - {posixpath.join(vps_shared_dir, ENV_FILENAME)}\n"
        if has_env
        else ""
    )

    volumes: list[str] = []
    for rel in normalized_items:
        if rel == ENV_FILENAME:
            continue
        volumes.append(f"      - {posixpath.join(vps_shared_dir, rel)}:/app/{rel}")
    volumes_block = "    volumes:\n" + "\n".join(volumes) + "\n" if volumes else ""

    return (
        "services:\n"
        f"  {safe_name}:\n"
        "    build: .\n"
        "    restart: unless-stopped\n"
        f"{env_block}"
        "    ports:\n"
        f'      - "{host_prefix}{h_port}:{c_port}"\n'
        f"{volumes_block}"
    )


def _sanitize_systemd_value(value: str, label: str) -> str:
    if "\n" in value or "\r" in value or "\x00" in value:
        raise SecurityValidationError(f"{label} must not contain newline or null characters.")
    return value


def generate_systemd_unit(
    service_name: str,
    current_link: str,
    start_command: str,
    vps_user: str,
    shared_env_path: str,
) -> str:
    """Generate a systemd service unit pointing at the atomic current/ symlink."""
    safe_name = validate_service_name(service_name)
    safe_user = _sanitize_systemd_value(vps_user.strip(), "vps_user")
    safe_cwd = _sanitize_systemd_value(current_link.strip(), "current_link")
    safe_env = _sanitize_systemd_value(shared_env_path.strip(), "shared_env_path")
    raw_cmd = start_command.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").strip()
    cmd = raw_cmd or "/usr/bin/env echo 'Set ExecStart'"
    escaped_cmd = cmd.replace("%", "%%").replace("'", "'\\''")
    return (
        "[Unit]\n"
        f"Description=Auto Deploy Service ({safe_name})\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={safe_user}\n"
        f"WorkingDirectory={safe_cwd}\n"
        f"EnvironmentFile=-{safe_env}\n"
        f"ExecStart=/bin/bash -lc '{escaped_cmd}'\n"
        "Restart=always\n"
        "RestartSec=5\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def nginx_snippet_path(site_name: str) -> str:
    """Return canonical path for the include snippet safely updated on re-deploy."""
    cleaned = site_name.strip().lower().rstrip(".")
    if len(cleaned) <= MAX_NGINX_SNIPPET_DOMAIN_LEN:
        safe_name = validate_service_name(cleaned)
        return posixpath.join(NGINX_SNIPPETS_DIR, f"autodeploy-{safe_name}.conf")
    safe_domain = validate_domain(cleaned)
    digest = hashlib.sha256(safe_domain.encode("utf-8")).hexdigest()[:12]
    prefix = safe_domain[:40].rstrip(".-")
    return posixpath.join(NGINX_SNIPPETS_DIR, f"autodeploy-{prefix}-{digest}.conf")


def generate_nginx_proxy_snippet(
    app_port: int,
    *,
    is_static: bool = False,
    static_root: str = "",
) -> str:
    """Generate location directives stored in a separate include snippet."""
    if is_static and static_root:
        return (
            f"root {static_root};\n"
            "index index.html index.htm;\n"
            "location / {\n"
            "    try_files $uri $uri/ /index.html;\n"
            "}\n"
        )
    return (
        "location / {\n"
        f"    proxy_pass http://127.0.0.1:{int(app_port)};\n"
        "    proxy_http_version 1.1;\n"
        "    proxy_set_header Upgrade $http_upgrade;\n"
        "    proxy_set_header Connection 'upgrade';\n"
        "    proxy_set_header Host $host;\n"
        "    proxy_set_header X-Real-IP $remote_addr;\n"
        "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "    proxy_set_header X-Forwarded-Proto $scheme;\n"
        "    proxy_cache_bypass $http_upgrade;\n"
        "}\n"
    )


def generate_nginx_site_config(domain: str, snippet_path: str) -> str:
    """Generate initial HTTP Nginx server block including our replaceable snippet."""
    return (
        "server {\n"
        "    listen 80;\n"
        "    listen [::]:80;\n"
        f"    server_name {domain};\n\n"
        f"    include {snippet_path};\n"
        "}\n"
    )
