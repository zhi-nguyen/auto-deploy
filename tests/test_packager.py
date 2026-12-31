"""Unit tests for Windows-safe .tar.gz packager (LF, POSIX mode, .deployignore)."""

from __future__ import annotations

import tarfile
from pathlib import Path

from app.core.constants import POSIX_EXEC_MODE, POSIX_FILE_MODE
from app.services.packager import create_project_archive


def test_packager_normalizes_lf_sets_modes_and_respects_ignore(tmp_path: Path) -> None:
    src = tmp_path / "project"
    src.mkdir()

    # Should be normalized to LF and marked executable (0o755)
    (src / "entrypoint.sh").write_bytes(b"#!/bin/bash\r\necho hello\r\n")
    # Shebang script without .sh extension should also get 0o755
    (src / "run_tool").write_bytes(b"#!/usr/bin/env python3\r\nprint(1)\r\n")
    # Regular text file gets 0o644 and LF normalization
    (src / "Dockerfile").write_bytes(b"FROM python:3.11-slim\r\n")
    (src / "app.py").write_bytes(b"print('ok')\r\n")

    # Ignored files / dirs
    (src / ".env").write_text("SECRET=local-only", encoding="utf-8")
    nm = src / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text("module.exports = {}", encoding="utf-8")
    (src / ".deployignore").write_text("ignored_dir\n*.tmp\n", encoding="utf-8")
    (src / "ignored_dir").mkdir()
    (src / "ignored_dir" / "secret.txt").write_text("nope", encoding="utf-8")
    (src / "scratch.tmp").write_text("nope", encoding="utf-8")

    archive = tmp_path / "out.tar.gz"
    res = create_project_archive(str(src), archive)
    assert res.file_count >= 4
    assert archive.is_file()

    with tarfile.open(archive, "r:gz") as tar:
        names = set(tar.getnames())
        assert "entrypoint.sh" in names
        assert "run_tool" in names
        assert "Dockerfile" in names
        assert "app.py" in names
        assert ".env" not in names
        assert "node_modules/pkg/index.js" not in names
        assert "ignored_dir/secret.txt" not in names
        assert "scratch.tmp" not in names

        sh_info = tar.getmember("entrypoint.sh")
        assert sh_info.mode == POSIX_EXEC_MODE
        sh_bytes = tar.extractfile(sh_info).read()  # type: ignore[union-attr]
        assert b"\r" not in sh_bytes

        tool_info = tar.getmember("run_tool")
        assert tool_info.mode == POSIX_EXEC_MODE

        docker_info = tar.getmember("Dockerfile")
        assert docker_info.mode == POSIX_FILE_MODE
        docker_bytes = tar.extractfile(docker_info).read()  # type: ignore[union-attr]
        assert b"\r" not in docker_bytes
