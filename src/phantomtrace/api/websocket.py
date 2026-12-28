"""The live event stream."""

import asyncio
import json
from contextlib import suppress

import anyio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from phantomtrace.api.auth import token_matches
from phantomtrace.api.broadcaster import Broadcaster, TooManyClients
from phantomtrace.config import Settings

router = APIRouter()

_AUTH_TIMEOUT = 5.0


async def _authenticated(socket: WebSocket, settings: Settings) -> bool:
    """The first message must be {"token": "..."}. Never put it in the URL."""
    try:
        text = await asyncio.wait_for(socket.receive_text(), _AUTH_TIMEOUT)
        message = json.loads(text)
        return token_matches(settings, str(message["token"]))
    except (TimeoutError, ValueError, KeyError, TypeError):
        return False


async def _send(socket: WebSocket, queue: asyncio.Queue[str]) -> None:
    with suppress(WebSocketDisconnect):
        while True:
            await socket.send_text(await queue.get())


async def _wait_for_disconnect(socket: WebSocket) -> None:
    while (await socket.receive())["type"] != "websocket.disconnect":
        pass  # clients have nothing more to say


@router.websocket("/ws/events")
async def events(socket: WebSocket) -> None:
    settings: Settings = socket.app.state.settings
    broadcaster: Broadcaster = socket.app.state.broadcaster

    # Browsers always send Origin. This stops other websites using the API.
    origin = socket.headers.get("origin")
    if origin is not None and origin not in settings.api_allowed_origins:
        await socket.close(status.WS_1008_POLICY_VIOLATION)
        return
    await socket.accept()
    try:
        if not await _authenticated(socket, settings):
            await socket.close(status.WS_1008_POLICY_VIOLATION)
            return
        with broadcaster.subscribe() as queue:
            await socket.send_json({"type": "ready"})
            # anyio (which FastAPI runs on) cancels and cleans up child tasks.
            async with anyio.create_task_group() as group:
                group.start_soon(_send, socket, queue)
                await _wait_for_disconnect(socket)
                group.cancel_scope.cancel()
    except TooManyClients:
        await socket.close(status.WS_1013_TRY_AGAIN_LATER)
    except WebSocketDisconnect:
        pass
