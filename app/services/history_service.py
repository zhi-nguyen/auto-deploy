"""Bounded local deploy history store (metadata + already-redacted log snapshots)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from app.core.constants import MAX_HISTORY_ENTRIES
from app.core.logger import get_logger
from app.models.job import DeployJobState, LogEvent
from app.models.phase3 import DeployHistoryDetail, DeployHistorySummary

logger = get_logger(__name__)


class HistoryService:
    """Persists recent deploy job summaries and redacted logs in data/history.json."""

    def __init__(
        self,
        history_path: Path,
        max_entries: int = MAX_HISTORY_ENTRIES,
    ) -> None:
        self._path = history_path
        self._max_entries = max(1, max_entries)

    def _read_raw(self) -> list[dict[str, object]]:
        if not self._path.is_file():
            return []
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            logger.warning("Could not parse history file %s; resetting read.", self._path)
            return []

    def _write_raw(self, entries: list[dict[str, object]]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(entries, indent=2, ensure_ascii=False)
        fd, tmp_name = tempfile.mkstemp(prefix=".history_", suffix=".tmp", dir=str(self._path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, self._path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def record_job(
        self,
        state: DeployJobState,
        logs: list[LogEvent],
        *,
        stack_id: str = "",
        service_name: str = "",
        deploy_mode: str = "",
    ) -> DeployHistoryDetail:
        detail = DeployHistoryDetail(
            job_id=state.job_id,
            status=state.status,
            vps_host=state.vps_host,
            vps_path=state.vps_path,
            release_id=state.release_id,
            stack_id=stack_id,
            service_name=service_name,
            deploy_mode=deploy_mode,
            created_at=state.created_at,
            finished_at=state.finished_at,
            error=state.error,
            warnings=list(state.warnings),
            logs=list(logs),
        )
        entries = [e for e in self._read_raw() if e.get("job_id") != state.job_id]
        entries.insert(0, detail.model_dump())
        entries = entries[: self._max_entries]
        self._write_raw(entries)
        return detail

    def list_history(self) -> list[DeployHistorySummary]:
        summaries: list[DeployHistorySummary] = []
        for entry in self._read_raw():
            summaries.append(
                DeployHistorySummary(
                    job_id=str(entry.get("job_id", "")),
                    status=str(entry.get("status", "")),
                    vps_host=str(entry.get("vps_host", "")),
                    vps_path=str(entry.get("vps_path", "")),
                    release_id=str(entry.get("release_id", "")),
                    stack_id=str(entry.get("stack_id", "")),
                    service_name=str(entry.get("service_name", "")),
                    deploy_mode=str(entry.get("deploy_mode", "")),
                    created_at=str(entry.get("created_at", "")),
                    finished_at=entry.get("finished_at") if isinstance(entry.get("finished_at"), str) else None,
                    error=entry.get("error") if isinstance(entry.get("error"), str) else None,
                    warnings=list(entry.get("warnings", [])) if isinstance(entry.get("warnings"), list) else [],
                )
            )
        return summaries

    def get_detail(self, job_id: str) -> DeployHistoryDetail | None:
        for entry in self._read_raw():
            if entry.get("job_id") == job_id:
                return DeployHistoryDetail.model_validate(entry)
        return None

    def delete_entry(self, job_id: str) -> bool:
        existing = self._read_raw()
        remaining = [e for e in existing if e.get("job_id") != job_id]
        if len(remaining) == len(existing):
            return False
        self._write_raw(remaining)
        return True
