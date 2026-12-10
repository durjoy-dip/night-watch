"""Starlette HTTP routes for Night Watch: GET /health and POST /decide."""

from __future__ import annotations

import logging
from pathlib import Path
import time

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from .sequencing import SessionRegistry
from .validation import ApiError

logger = logging.getLogger("nightwatch")

_revision_file = Path(__file__).resolve().parent.parent / ".nightwatch-revision"
_revision = _revision_file.read_text().strip() if _revision_file.is_file() else ""


def create_app(registry: SessionRegistry | None = None) -> Starlette:
    reg = registry if registry is not None else SessionRegistry()

    async def health(request: Request) -> JSONResponse:
        headers = {"X-Nightwatch-Revision": _revision} if _revision else {}
        return JSONResponse({"status": "ok"}, headers=headers)

    async def decide(request: Request) -> JSONResponse:
        started = time.monotonic()
        raw = await request.body()
        try:
            status, body = await reg.handle_raw(raw)
        except ApiError as err:
            status, body = err.status, {"error": err.code}
        elapsed_ms = (time.monotonic() - started) * 1000.0
        if status >= 422 or elapsed_ms >= 1000.0:
            logger.warning("POST /decide status=%d duration_ms=%.1f", status, elapsed_ms)
        return JSONResponse(body, status_code=status)

    application = Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/decide", decide, methods=["POST"]),
        ]
    )
    application.state.registry = reg
    return application


app = create_app()
