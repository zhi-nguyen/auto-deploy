"""Per-(VPS_HOST, VPS_PATH) concurrency lock manager."""

from __future__ import annotations

import asyncio


class DeployLockConflictError(RuntimeError):
    """Raised when a deploy is already active for the same (VPS_HOST, VPS_PATH)."""


class TargetLockManager:
    """Prevents simultaneous deployments targeting the same VPS path."""

    def __init__(self) -> None:
        self._active: dict[tuple[str, str], str] = {}
        self._guard = asyncio.Lock()

    async def acquire(self, target_key: tuple[str, str], job_id: str) -> None:
        async with self._guard:
            existing = self._active.get(target_key)
            if existing is not None:
                raise DeployLockConflictError(
                    f"Another deploy job ({existing}) is already running for "
                    f"{target_key[0]}:{target_key[1]}."
                )
            self._active[target_key] = job_id

    async def release(self, target_key: tuple[str, str], job_id: str) -> None:
        async with self._guard:
            if self._active.get(target_key) == job_id:
                del self._active[target_key]

    async def active_job_for(self, target_key: tuple[str, str]) -> str | None:
        async with self._guard:
            return self._active.get(target_key)
