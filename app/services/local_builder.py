"""Optional local build runner for SPA/static projects to avoid VPS OOM on low-RAM servers."""

from __future__ import annotations

import asyncio
import shutil
from collections.abc import Callable
from pathlib import Path

from app.core.constants import ALLOWED_LOCAL_BUILD_TOOLS, DEFAULT_STATIC_BUILD_DIRS
from app.core.security import SecurityValidationError


def _parse_allowlisted_build_command(command: str) -> list[str]:
    parts = command.strip().split()
    if not parts:
        raise SecurityValidationError("Build command cannot be empty.")
    tool = parts[0].lower()
    if tool not in ALLOWED_LOCAL_BUILD_TOOLS:
        raise SecurityValidationError(
            f"Local build only allows {', '.join(sorted(ALLOWED_LOCAL_BUILD_TOOLS))}; got {tool!r}."
        )
    resolved = shutil.which(tool)
    if not resolved:
        raise FileNotFoundError(f"Build tool '{tool}' is not installed on this Windows machine.")
    return [resolved, *parts[1:]]


async def run_local_static_build(
    project_dir: str,
    build_command: str,
    output_dir_override: str | None = None,
    *,
    on_log: Callable[[str], None] | None = None,
) -> Path:
    """Execute allowlisted npm/pnpm/yarn build locally (no shell) and return output directory."""
    root = Path(project_dir).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Project folder not found: {project_dir}")

    argv = _parse_allowlisted_build_command(build_command)
    if on_log:
        on_log(f"Running local build: {' '.join(argv)}")

    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(root),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    assert proc.stdout is not None
    while True:
        line = await proc.stdout.readline()
        if not line:
            break
        if on_log:
            on_log(line.decode("utf-8", errors="replace").rstrip())
    exit_code = await proc.wait()
    if exit_code != 0:
        raise RuntimeError(f"Local build failed with exit code {exit_code}.")

    candidates = (
        [output_dir_override.strip()]
        if output_dir_override and output_dir_override.strip()
        else list(DEFAULT_STATIC_BUILD_DIRS)
    )
    for rel in candidates:
        candidate = (root / rel).resolve()
        if candidate.is_dir() and root in candidate.parents:
            if on_log:
                on_log(f"Local build artifact ready: {candidate}")
            return candidate

    raise FileNotFoundError(
        f"Build succeeded but output folder was not found ({', '.join(candidates)})."
    )
