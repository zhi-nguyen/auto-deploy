"""Local launcher printing the tokenized URL and opening the default browser."""

from __future__ import annotations

import threading
import time
import webbrowser

import uvicorn

from app.core.config import get_settings


def _open_browser_later(url: str) -> None:
    time.sleep(1.0)
    webbrowser.open(url)


def main() -> None:
    settings = get_settings()
    url = f"http://{settings.app_host}:{settings.app_port}/?token={settings.app_session_token}"
    print("=" * 64)
    print("  Auto Deploy VPS (Local UI)")
    print(f"  Open: {url}")
    print("  Keep this window open while deploying. Press Ctrl+C to stop.")
    print("=" * 64)
    if settings.auto_open_browser:
        threading.Thread(target=_open_browser_later, args=(url,), daemon=True).start()
    uvicorn.run(
        "app.main:app",
        host=settings.app_host,
        port=settings.app_port,
        reload=False,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
