"""Assemble the FastAPI application."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

import psycopg
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from phantomtrace import __version__
from phantomtrace.api import routes, websocket
from phantomtrace.api.auth import MIN_TOKEN_LENGTH
from phantomtrace.api.broadcaster import Broadcaster, listen
from phantomtrace.config import Settings
from phantomtrace.forensics.store import EvidenceError

logger = logging.getLogger(__name__)


def create_app(settings: Settings, *, subscribe: bool = True) -> FastAPI:
    token = settings.api_token
    if token is None or len(token.get_secret_value()) < MIN_TOKEN_LENGTH:
        raise ValueError(f"PHANTOMTRACE_API_TOKEN needs {MIN_TOKEN_LENGTH}+ characters")
    broadcaster = Broadcaster()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(listen(settings, broadcaster)) if subscribe else None
        yield
        if task:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    development = settings.environment == "development"
    app = FastAPI(
        title="PHANTOMTRACE",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if development else None,
        redoc_url=None,
        openapi_url="/openapi.json" if development else None,
    )
    app.state.settings = settings
    app.state.broadcaster = broadcaster
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.api_allowed_origins,
        allow_methods=["GET"],
        allow_headers=["Authorization"],
    )
    # Rejecting unknown Host headers defends against DNS rebinding.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.api_allowed_hosts)

    @app.exception_handler(EvidenceError)
    async def evidence_error(request: Request, error: EvidenceError) -> JSONResponse:
        code = 404 if str(error).startswith("no case") else 503
        return JSONResponse({"detail": str(error)}, status_code=code)

    @app.exception_handler(psycopg.Error)
    async def database_error(request: Request, error: psycopg.Error) -> JSONResponse:
        # Details go to the log, not to the client.
        logger.error("database error", extra={"reason": type(error).__name__})
        return JSONResponse({"detail": "database unavailable"}, status_code=503)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    app.include_router(routes.router)
    app.include_router(websocket.router)
    return app
