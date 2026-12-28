"""Print live events from the API. Reads the token from your settings."""

import asyncio
import json
from contextlib import suppress

from websockets.asyncio.client import connect

from phantomtrace.config import load_settings


async def watch() -> None:
    settings = load_settings()
    if settings.api_token is None:
        raise SystemExit("set PHANTOMTRACE_API_TOKEN in .env")
    url = f"ws://{settings.api_host}:{settings.api_port}/ws/events"
    async with connect(url) as socket:
        token = settings.api_token.get_secret_value()
        await socket.send(json.dumps({"token": token}))
        async for message in socket:
            print(message, flush=True)


if __name__ == "__main__":
    with suppress(KeyboardInterrupt):
        asyncio.run(watch())
