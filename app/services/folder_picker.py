"""Native OS folder picker run inside a short-lived subprocess so FastAPI never blocks."""

from __future__ import annotations

import asyncio
import json
import sys

from app.core.constants import FOLDER_PICKER_TIMEOUT_SECONDS
from app.models.project import FolderSelectResult

_PICKER_SCRIPT = (
    "import json, tkinter as tk; "
    "from tkinter import filedialog; "
    "root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True); "
    "path = filedialog.askdirectory(title='Chọn thư mục dự án cần deploy'); "
    "root.destroy(); "
    "print(json.dumps({'path': path or ''}))"
)


async def pick_local_folder() -> FolderSelectResult:
    """Launch native folder selection dialog via subprocess."""
    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            _PICKER_SCRIPT,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(),
            timeout=FOLDER_PICKER_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        return FolderSelectResult(selected=False, message="Folder dialog timed out.")
    except OSError as exc:
        return FolderSelectResult(
            selected=False,
            message=f"Could not open native folder dialog: {exc}. Paste the path manually instead.",
        )

    if proc.returncode != 0:
        err_msg = stderr.decode("utf-8", errors="ignore").strip()
        return FolderSelectResult(
            selected=False,
            message=f"Folder dialog unavailable ({err_msg or 'exit error'}). Paste the path manually.",
        )

    try:
        payload = json.loads(stdout.decode("utf-8", errors="ignore").strip() or "{}")
    except json.JSONDecodeError:
        return FolderSelectResult(
            selected=False,
            message="Invalid folder dialog response. Paste the path manually.",
        )

    selected_path = str(payload.get("path", "")).strip()
    if not selected_path:
        return FolderSelectResult(selected=False, message="No folder selected.")
    return FolderSelectResult(selected=True, path=selected_path)
