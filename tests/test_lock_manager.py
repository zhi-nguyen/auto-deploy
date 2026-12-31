"""Unit tests for per-target concurrency lock manager."""

from __future__ import annotations

import pytest

from app.services.lock_manager import DeployLockConflictError, TargetLockManager


async def test_lock_prevents_concurrent_same_target() -> None:
    manager = TargetLockManager()
    key = ("203.0.113.10", "/var/www/app")
    await manager.acquire(key, "job-1")

    with pytest.raises(DeployLockConflictError):
        await manager.acquire(key, "job-2")

    # Different path on same host is allowed concurrently.
    other_key = ("203.0.113.10", "/var/www/other-app")
    await manager.acquire(other_key, "job-2")

    await manager.release(key, "job-1")
    await manager.acquire(key, "job-3")
    assert await manager.active_job_for(key) == "job-3"
