"""WebSocket endpoint streaming redacted deploy logs in real time."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.api.deps import verify_ws_connection
from app.services.deploy_service import DeployService

router = APIRouter(tags=["ws"])


@router.websocket("/ws/logs/{job_id}")
async def stream_job_logs(websocket: WebSocket, job_id: str) -> None:
    """Authenticate Host/Origin/token before upgrading and stream job log events."""
    settings = websocket.app.state.settings
    allowed, reason = verify_ws_connection(websocket, settings)
    if not allowed:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason=reason)
        return

    service: DeployService = websocket.app.state.deploy_service
    if service.get_job_state(job_id) is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Job not found.")
        return

    await websocket.accept()
    queue = service.subscribe(job_id)
    if queue is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Job unavailable.")
        return

    try:
        # Replay existing buffered events first so late subscribers do not miss output.
        for past_event in service.get_job_logs(job_id):
            await websocket.send_json(past_event.model_dump())

        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=1.0)
                await websocket.send_json(event.model_dump())
            except TimeoutError:
                state = service.get_job_state(job_id)
                if state and state.finished_at and queue.empty():
                    await websocket.send_json({"type": "job_finished", "status": state.status})
                    break
    except WebSocketDisconnect:
        pass
    finally:
        service.unsubscribe(job_id, queue)
