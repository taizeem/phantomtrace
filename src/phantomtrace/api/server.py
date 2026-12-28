"""The `phantomtrace serve` command."""

import os
import sys

import uvicorn

from phantomtrace.api.app import create_app
from phantomtrace.config import Settings


def run(settings: Settings) -> int:
    if os.geteuid() == 0:
        print("error: never run the API as root", file=sys.stderr)
        return 2
    try:
        app = create_app(settings)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        ws_max_size=4096,  # clients only ever send their token
        server_header=False,
    )
    return 0
