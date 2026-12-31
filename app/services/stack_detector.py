"""Local project tech stack detector (MVP priority list)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.core.constants import (
    COMPOSE_FILENAMES,
    DEFAULT_PORT_DJANGO,
    DEFAULT_PORT_FASTAPI,
    DEFAULT_PORT_FLASK,
    DEFAULT_PORT_NODE,
    DEFAULT_PORT_STATIC,
    DEFAULT_SHARED_ITEMS,
    DEPLOY_MODE_DOCKER,
    DEPLOY_MODE_NATIVE,
    STACK_CUSTOM,
    STACK_DOCKER_COMPOSE,
    STACK_DOCKERFILE,
    STACK_NEXTJS,
    STACK_NODE_BACKEND,
    STACK_PYTHON_DJANGO,
    STACK_PYTHON_FASTAPI,
    STACK_PYTHON_FLASK,
    STACK_PYTHON_GENERIC,
    STACK_STATIC,
    STACK_VITE_SPA,
)
from app.models.project import StackInfo


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _read_package_json(root: Path) -> dict[str, Any] | None:
    pkg_file = root / "package.json"
    if not pkg_file.is_file():
        return None
    try:
        data = json.loads(pkg_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _detect_package_manager(root: Path) -> str:
    if (root / "pnpm-lock.yaml").is_file():
        return "pnpm"
    if (root / "yarn.lock").is_file():
        return "yarn"
    return "npm"


def _detect_python_stack(root: Path, markers: list[str]) -> StackInfo:
    combined_deps = ""
    for name in ("requirements.txt", "pyproject.toml", "Pipfile"):
        candidate = root / name
        if candidate.is_file():
            markers.append(name)
            combined_deps += "\n" + _read_text_safe(candidate).lower()

    install_cmd = (
        "python3 -m venv .venv && .venv/bin/pip install --upgrade pip && "
        ".venv/bin/pip install -r requirements.txt"
        if (root / "requirements.txt").is_file()
        else "python3 -m venv .venv && .venv/bin/pip install --upgrade pip && .venv/bin/pip install ."
    )

    if (root / "manage.py").is_file() or "django" in combined_deps:
        if (root / "manage.py").is_file():
            markers.append("manage.py")
        return StackInfo(
            stack_id=STACK_PYTHON_DJANGO,
            stack_label="Python (Django)",
            recommended_mode=DEPLOY_MODE_NATIVE,
            markers_found=markers,
            install_command=install_cmd,
            build_command=".venv/bin/python manage.py collectstatic --noinput",
            start_command=".venv/bin/gunicorn config.wsgi:application --bind 127.0.0.1:8000",
            app_port=DEFAULT_PORT_DJANGO,
            healthcheck_path="/",
            shared_items=list(DEFAULT_SHARED_ITEMS),
            notes=["Update 'config.wsgi:application' to match your Django project module."],
        )

    if "fastapi" in combined_deps:
        return StackInfo(
            stack_id=STACK_PYTHON_FASTAPI,
            stack_label="Python (FastAPI)",
            recommended_mode=DEPLOY_MODE_NATIVE,
            markers_found=markers,
            install_command=install_cmd,
            build_command="",
            start_command=".venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000",
            app_port=DEFAULT_PORT_FASTAPI,
            healthcheck_path="/",
            shared_items=list(DEFAULT_SHARED_ITEMS),
            notes=["Verify the ASGI entrypoint (e.g. app.main:app or main:app)."],
        )

    if "flask" in combined_deps:
        return StackInfo(
            stack_id=STACK_PYTHON_FLASK,
            stack_label="Python (Flask)",
            recommended_mode=DEPLOY_MODE_NATIVE,
            markers_found=markers,
            install_command=install_cmd,
            build_command="",
            start_command=".venv/bin/gunicorn app:app --bind 127.0.0.1:5000",
            app_port=DEFAULT_PORT_FLASK,
            healthcheck_path="/",
            shared_items=list(DEFAULT_SHARED_ITEMS),
        )

    return StackInfo(
        stack_id=STACK_PYTHON_GENERIC,
        stack_label="Python",
        confidence="medium",
        recommended_mode=DEPLOY_MODE_NATIVE,
        markers_found=markers,
        install_command=install_cmd,
        build_command="",
        start_command=".venv/bin/python main.py",
        app_port=DEFAULT_PORT_FASTAPI,
        healthcheck_path="/",
        shared_items=list(DEFAULT_SHARED_ITEMS),
    )


def _detect_node_stack(root: Path, pkg: dict[str, Any]) -> StackInfo:
    pm = _detect_package_manager(root)
    install_cmd = {
        "pnpm": "pnpm install --frozen-lockfile",
        "yarn": "yarn install --frozen-lockfile",
        "npm": "npm ci" if (root / "package-lock.json").is_file() else "npm install",
    }[pm]
    run_prefix = "npm run" if pm == "npm" else pm

    deps: dict[str, Any] = {}
    for section in ("dependencies", "devDependencies"):
        if isinstance(pkg.get(section), dict):
            deps.update(pkg[section])
    scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}

    markers = ["package.json"]
    if any((root / f).is_file() for f in ("next.config.js", "next.config.mjs", "next.config.ts")) or "next" in deps:
        markers.append("next.config")
        return StackInfo(
            stack_id=STACK_NEXTJS,
            stack_label="Next.js",
            recommended_mode=DEPLOY_MODE_NATIVE,
            markers_found=markers,
            install_command=install_cmd,
            build_command=f"{run_prefix} build" if "build" in scripts else "",
            start_command=f"{run_prefix} start",
            app_port=DEFAULT_PORT_NODE,
            healthcheck_path="/",
            shared_items=[".env", "logs"],
            notes=["On VPS with <= 2 GB RAM, Next.js build may OOM without swap."],
        )

    if any((root / f).is_file() for f in ("vite.config.js", "vite.config.ts", "vite.config.mjs")) or "vite" in deps:
        markers.append("vite.config")
        return StackInfo(
            stack_id=STACK_VITE_SPA,
            stack_label="Vite SPA (React / Vue / Svelte)",
            recommended_mode=DEPLOY_MODE_NATIVE,
            markers_found=markers,
            install_command=install_cmd,
            build_command=f"{run_prefix} build" if "build" in scripts else "",
            start_command="",
            app_port=DEFAULT_PORT_STATIC,
            healthcheck_path="/",
            shared_items=[".env"],
            notes=["Static SPA builds into dist/. Serve via Nginx in Phase 2 or custom static server."],
        )

    return StackInfo(
        stack_id=STACK_NODE_BACKEND,
        stack_label="Node.js Backend",
        recommended_mode=DEPLOY_MODE_NATIVE,
        markers_found=markers,
        install_command=install_cmd,
        build_command=f"{run_prefix} build" if "build" in scripts else "",
        start_command=f"{run_prefix} start" if "start" in scripts else "node index.js",
        app_port=DEFAULT_PORT_NODE,
        healthcheck_path="/",
        shared_items=[".env", "data", "media", "logs"],
    )


def detect_stack(local_path: str) -> StackInfo:
    """Inspect a local project folder and return detected stack info."""
    root = Path(local_path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Local folder does not exist: {local_path}")
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {local_path}")

    # 1. Existing Docker Compose takes highest priority
    for compose_name in COMPOSE_FILENAMES:
        if (root / compose_name).is_file():
            notes = ["Existing Compose file detected. Verify published ports bind 127.0.0.1 if behind Nginx/ufw."]
            return StackInfo(
                stack_id=STACK_DOCKER_COMPOSE,
                stack_label="Docker Compose (có sẵn)",
                recommended_mode=DEPLOY_MODE_DOCKER,
                markers_found=[compose_name],
                compose_file=compose_name,
                dockerfile_path="Dockerfile" if (root / "Dockerfile").is_file() else None,
                app_port=DEFAULT_PORT_FASTAPI,
                healthcheck_path="/",
                shared_items=[".env"],
                notes=notes,
            )

    # 2. Existing Dockerfile
    if (root / "Dockerfile").is_file():
        return StackInfo(
            stack_id=STACK_DOCKERFILE,
            stack_label="Dockerfile (có sẵn)",
            recommended_mode=DEPLOY_MODE_DOCKER,
            markers_found=["Dockerfile"],
            dockerfile_path="Dockerfile",
            app_port=DEFAULT_PORT_FASTAPI,
            healthcheck_path="/",
            shared_items=[".env"],
            notes=["Container port will be bound to 127.0.0.1 to respect ufw."],
        )

    # 3. Python
    if any((root / name).is_file() for name in ("requirements.txt", "pyproject.toml", "manage.py", "Pipfile")):
        return _detect_python_stack(root, [])

    # 4. Node.js / Next.js / Vite
    pkg = _read_package_json(root)
    if pkg is not None:
        return _detect_node_stack(root, pkg)

    # 5. Static HTML
    if (root / "index.html").is_file():
        return StackInfo(
            stack_id=STACK_STATIC,
            stack_label="Static Website (HTML/CSS/JS)",
            recommended_mode=DEPLOY_MODE_NATIVE,
            markers_found=["index.html"],
            app_port=DEFAULT_PORT_STATIC,
            healthcheck_path="/",
            shared_items=[],
        )

    # 6. Custom fallback
    return StackInfo(
        stack_id=STACK_CUSTOM,
        stack_label="Custom / Unknown Stack",
        confidence="low",
        recommended_mode=DEPLOY_MODE_NATIVE,
        markers_found=[],
        app_port=DEFAULT_PORT_FASTAPI,
        healthcheck_path="/",
        shared_items=list(DEFAULT_SHARED_ITEMS),
        notes=["No known stack marker found. Enter custom Install/Build/Start commands."],
    )
