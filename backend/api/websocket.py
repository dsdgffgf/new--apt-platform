"""
WebSocket real-time log streaming.

Endpoints
---------
WS  /ws/logs/{task_id}    — per-task log stream
WS  /ws/warroom            — global warroom event stream

ConnectionManager
-----------------
Global singleton that tracks WebSocket connections keyed by ``task_id``
and a separate pool of warroom (global overview) connections.

Any backend component can call:

* ``manager.broadcast(task_id, message)`` — push to watchers of one task
* ``manager.broadcast_warroom(message)`` — push to all warroom dashboards

Log event types (consumed by the frontend)
------------------------------------------
=============  ======================================================
``ai_think``   LLM thinking / planning / critic output
``tool_exec``  A security tool (nmap, hydra, …) produced output
``vuln_found`` A vulnerability was identified
``shell_got``  A shell or credential was successfully obtained
=============  ======================================================
"""

import asyncio
from typing import Any, Dict, Optional, Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from loguru import logger

from core.config import settings

router = APIRouter()


def _verify_ws_token(token: Optional[str]) -> bool:
    """Validate a WebSocket token from query string against the whitelist."""
    if settings.BYPASS_AUTH:
        return True
    whitelist = settings.auth_tokens
    if not whitelist:
        return False
    if not token:
        return False
    return token in whitelist


class ConnectionManager:
    """
    Global WebSocket connection manager.

    Per-task connections are tracked in ``_connections``.
    Warroom (global dashboard) connections are tracked in ``_warroom_conns``.
    """

    def __init__(self) -> None:
        self._connections: Dict[str, Set[WebSocket]] = {}
        self._warroom_conns: Set[WebSocket] = set()

    # ── per-task ──────────────────────────────────────────────────────────

    async def connect(self, task_id: str, ws: WebSocket) -> None:
        """Accept a WebSocket and register it under *task_id*."""
        await ws.accept()
        self._connections.setdefault(task_id, set()).add(ws)
        from core.metrics import ws_connections as _ws_conns
        _ws_conns.inc()
        logger.info(
            f"[ws] client connected to task {task_id} "
            f"(total watchers: {len(self._connections[task_id])})"
        )

    def disconnect(self, task_id: str, ws: WebSocket) -> None:
        """Remove a WebSocket from the pool."""
        conns = self._connections.get(task_id, set())
        conns.discard(ws)
        if not conns:
            self._connections.pop(task_id, None)
        from core.metrics import ws_connections as _ws_conns
        _ws_conns.dec()
        try:
            asyncio.create_task(ws.close())
        except Exception:
            pass
        logger.debug(
            f"[ws] client disconnected from task {task_id} "
            f"(remaining: {len(conns)})"
        )

    async def broadcast(self, task_id: str, message: Dict[str, Any]) -> None:
        """
        Push a JSON message to every WebSocket watching *task_id*.

        Disconnected clients are cleaned up silently.
        """
        from core.metrics import ws_messages as _ws_msgs
        _ws_msgs.labels(type=message.get("type", "unknown")).inc()

        conns = self._connections.get(task_id, set())
        if not conns:
            return

        stale: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        for ws in stale:
            self.disconnect(task_id, ws)

    # ── warroom (global) ───────────────────────────────────────────────────

    async def connect_warroom(self, ws: WebSocket) -> None:
        """Accept a WebSocket and register it in the warroom pool."""
        await ws.accept()
        self._warroom_conns.add(ws)
        from core.metrics import ws_connections as _ws_conns
        _ws_conns.inc()
        logger.info(f"[ws] warroom client connected (total: {len(self._warroom_conns)})")

    def disconnect_warroom(self, ws: WebSocket) -> None:
        """Remove a warroom WebSocket from the pool."""
        self._warroom_conns.discard(ws)
        from core.metrics import ws_connections as _ws_conns
        _ws_conns.dec()
        try:
            asyncio.create_task(ws.close())
        except Exception:
            pass
        logger.debug(f"[ws] warroom client disconnected (remaining: {len(self._warroom_conns)})")

    async def broadcast_warroom(self, message: Dict[str, Any]) -> None:
        """
        Push a JSON message to every warroom dashboard.

        Disconnected clients are cleaned up silently.
        """
        if not self._warroom_conns:
            return

        stale: list[WebSocket] = []
        for ws in self._warroom_conns:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)

        for ws in stale:
            self.disconnect_warroom(ws)


# ── singleton ────────────────────────────────────────────────────────────────

manager = ConnectionManager()


# ── endpoints ────────────────────────────────────────────────────────────────


@router.websocket("/ws/logs/{task_id}")
async def ws_logs(ws: WebSocket, task_id: str, token: str = Query("")) -> None:
    """
    Subscribe to real-time logs for a pentest task.

    The server pushes JSON messages with the following shape::

        {
          "type": "ai_think | tool_exec | vuln_found | shell_got",
          "message": "human-readable summary",
          "data":   { ... optional payload ... },
          "timestamp": "2026-06-08T12:34:56.789Z"
        }

    The client may send ping/pong text frames to keep the connection alive.
    Pass ?token= as a query parameter for authentication.
    """
    if not _verify_ws_token(token):
        await ws.close(code=4001, reason="Unauthorized: invalid or missing token")
        return

    await manager.connect(task_id, ws)

    await ws.send_json({
        "type": "ai_think",
        "message": f"Connected to task {task_id} — waiting for agent events …",
        "timestamp": "",
    })

    try:
        while True:
            data = await ws.receive_text()
            if data == "ping":
                await ws.send_text("pong")
    except WebSocketDisconnect:
        manager.disconnect(task_id, ws)
    except Exception as exc:
        logger.warning(f"[ws] error on task {task_id}: {exc}")
        manager.disconnect(task_id, ws)


@router.websocket("/ws/warroom")
async def ws_warroom(ws: WebSocket, token: str = Query("")) -> None:
    """
    Subscribe to the global warroom event stream.

    Receives a filtered subset of critical events from all active tasks::

        {
          "type": "shell_got | vuln_found | tool_exec",
          "task_id": "a1b2c3d4e5f6",
          "message": "human-readable summary",
          "data":   { ... },
          "timestamp": "2026-06-09T14:02:15.000Z"
        }

    The client may send "ping" text frames; the server replies with "pong".
    Pass ?token= as a query parameter for authentication.
    """
    if not _verify_ws_token(token):
        await ws.close(code=4001, reason="Unauthorized: invalid or missing token")
        return

    await manager.connect_warroom(ws)

    await ws.send_json({
        "type": "ai_think",
        "task_id": "",
        "message": "已连接至全局作战室 — 等待关键事件 …",
        "timestamp": "",
    })

    try:
        while True:
            data = await ws.receive_text()
            if data == "ping":
                await ws.send_text("pong")
    except WebSocketDisconnect:
        manager.disconnect_warroom(ws)
    except Exception as exc:
        logger.warning(f"[ws] warroom error: {exc}")
        manager.disconnect_warroom(ws)
