"""Deployment template generator: Dockerfile, compose.yaml (127.0.0.1), systemd, Nginx."""

from __future__ import annotations

import posixpath

from app.core.constants import (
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
from app.core.security import validate_service_name, validate_shared_relpath


def _split_cmd_to_exec_json(command: str) -> str:
    tokens = command.strip().split()
    if not tokens:
        return '["sh", "-c", "echo No start command configured"]'
    escaped = ", ".join(f'"{t.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"' for t in tokens)
    return f"[{escaped}]"


def generate_dockerfile(
    stack_id: str,
    app_port: int,
    build_command: str = "",
    start_command: str = "",
) -> str:
    """Generate a hardened, slim Dockerfile suited to the detected stack."""
    port = int(app_port)

    if stack_id in {STACK_PYTHON_FASTAPI, STACK_PYTHON_DJANGO, STACK_PYTHON_FLASK, STACK_PYTHON_GENERIC}:
        default_start = {
            STACK_PYTHON_DJANGO: f"gunicorn config.wsgi:application --bind 0.0.0.0:{port}",
            STACK_PYTHON_FLASK: f"gunicorn app:app --bind 0.0.0.0:{port}",
            STACK_PYTHON_GENERIC: "python main.py",
        }.get(stack_id, f"uvicorn app.main:app --host 0.0.0.0 --port {port}")
        cmd_str = (start_command or default_start).replace(".venv/bin/", "")
        extra_build = f"RUN {build_command.replace('.venv/bin/', '')}\n" if build_command.strip() else ""
        return (
            "FROM python:3.11-slim AS builder\n"
            "WORKDIR /app\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
            "COPY requirements.txt ./\n"
            "RUN pip install --no-cache-dir --prefix=/install -r requirements.txt\n\n"
            "FROM python:3.11-slim\n"
            "WORKDIR /app\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
            "RUN useradd --create-home --shell /bin/bash appuser\n"
            "COPY --from=builder /install /usr/local\n"
            "COPY --chown=appuser:appuser . .\n"
            f"{extra_build}"
            "USER appuser\n"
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
        build = build_command.strip() or "npm run build"
        return (
            "FROM node:20-alpine AS builder\n"
            "WORKDIR /app\n"
            "COPY package*.json ./\n"
            "RUN npm ci || npm install\n"
            "COPY . .\n"
            f"RUN {build}\n\n"
            "FROM nginx:1.27-alpine\n"
            "COPY --from=builder /app/dist /usr/share/nginx/html\n"
            "EXPOSE 80\n"
            'CMD ["nginx", "-g", "daemon off;"]\n'
        )

    if stack_id in {STACK_NEXTJS, STACK_NODE_BACKEND}:
        build_line = f"RUN {build_command.strip()}\n" if build_command.strip() else ""
        cmd_str = start_command.strip() or "npm start"
        return (
            "FROM node:20-alpine AS builder\n"
            "WORKDIR /app\n"
            "COPY package*.json ./\n"
            "RUN npm ci || npm install\n"
            "COPY . .\n"
            f"{build_line}\n"
            "FROM node:20-alpine\n"
            "WORKDIR /app\n"
            "ENV NODE_ENV=production\n"
            "RUN addgroup -S appgroup && adduser -S appuser -G appgroup\n"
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
) -> str:
    """Generate compose.yaml binding 127.0.0.1 by default to avoid bypassing ufw."""
    safe_name = validate_service_name(service_name)
    c_port = int(container_port or app_port)
    h_port = int(app_port)
    host_prefix = "127.0.0.1:" if bind_loopback else ""

    volumes: list[str] = []
    for raw_item in shared_items:
        rel = validate_shared_relpath(raw_item)
        if rel == ".env":
            continue
        volumes.append(f"      - {posixpath.join(vps_shared_dir, rel)}:/app/{rel}")
    volumes_block = "    volumes:\n" + "\n".join(volumes) + "\n" if volumes else ""

    return (
        "services:\n"
        f"  {safe_name}:\n"
        "    build: .\n"
        f"    container_name: {safe_name}\n"
        "    restart: unless-stopped\n"
        f"    env_file:\n      - {posixpath.join(vps_shared_dir, '.env')}\n"
        "    ports:\n"
        f'      - "{host_prefix}{h_port}:{c_port}"\n'
        f"{volumes_block}"
    )


def generate_systemd_unit(
    service_name: str,
    current_link: str,
    start_command: str,
    vps_user: str,
    shared_env_path: str,
) -> str:
    """Generate a systemd service unit pointing at the atomic current/ symlink."""
    safe_name = validate_service_name(service_name)
    cmd = start_command.strip() or "/usr/bin/env echo 'Set ExecStart'"
    return (
        "[Unit]\n"
        f"Description=Auto Deploy Service ({safe_name})\n"
        "After=network.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={vps_user}\n"
        f"WorkingDirectory={current_link}\n"
        f"EnvironmentFile=-{shared_env_path}\n"
        f"ExecStart=/bin/bash -lc '{cmd.replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'\n"
        "Restart=always\n"
        "RestartSec=5\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def nginx_snippet_path(site_name: str) -> str:
    """Return canonical path for the include snippet safely updated on re-deploy."""
    safe_name = validate_service_name(site_name)
    return posixpath.join(NGINX_SNIPPETS_DIR, f"autodeploy-{safe_name}.conf")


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
