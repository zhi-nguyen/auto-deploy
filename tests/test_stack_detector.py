"""Unit tests for priority stack detection."""

from __future__ import annotations

import json
from pathlib import Path

from app.core.constants import (
    DEPLOY_MODE_DOCKER,
    DEPLOY_MODE_NATIVE,
    STACK_CUSTOM,
    STACK_DOCKER_COMPOSE,
    STACK_DOCKERFILE,
    STACK_NEXTJS,
    STACK_NODE_BACKEND,
    STACK_PYTHON_DJANGO,
    STACK_PYTHON_FASTAPI,
    STACK_STATIC,
    STACK_VITE_SPA,
)
from app.services.stack_detector import detect_stack


def test_detect_docker_compose_priority(tmp_path: Path) -> None:
    (tmp_path / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM alpine\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("fastapi\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_DOCKER_COMPOSE
    assert info.recommended_mode == DEPLOY_MODE_DOCKER
    assert info.compose_file == "compose.yaml"


def test_detect_dockerfile(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_DOCKERFILE
    assert info.recommended_mode == DEPLOY_MODE_DOCKER


def test_detect_fastapi(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("fastapi==0.115.0\nuvicorn\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_PYTHON_FASTAPI
    assert info.recommended_mode == DEPLOY_MODE_NATIVE


def test_detect_django(tmp_path: Path) -> None:
    (tmp_path / "manage.py").write_text("#!/usr/bin/env python\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("Django>=5.0\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_PYTHON_DJANGO


def test_detect_nextjs(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"next": "15.0.0"}, "scripts": {"build": "next build", "start": "next start"}}),
        encoding="utf-8",
    )
    (tmp_path / "next.config.mjs").write_text("export default {}\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_NEXTJS


def test_detect_vite_spa(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"devDependencies": {"vite": "5.0.0"}, "scripts": {"build": "vite build"}}),
        encoding="utf-8",
    )
    (tmp_path / "vite.config.ts").write_text("export default {}\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_VITE_SPA


def test_detect_node_backend(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"express": "4.0.0"}, "scripts": {"start": "node server.js"}}),
        encoding="utf-8",
    )
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_NODE_BACKEND


def test_detect_static(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<h1>Hello</h1>\n", encoding="utf-8")
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_STATIC


def test_detect_custom_fallback(tmp_path: Path) -> None:
    info = detect_stack(str(tmp_path))
    assert info.stack_id == STACK_CUSTOM
    assert info.confidence == "low"
