from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


_revision_file = Path(__file__).resolve().parent.parent / ".nightwatch-revision"
_revision = _revision_file.read_text().strip() if _revision_file.is_file() else ""


async def health(request: Request) -> JSONResponse:
    headers = {"X-Nightwatch-Revision": _revision} if _revision else {}
    return JSONResponse({"status": "ok"}, headers=headers)


app = Starlette(routes=[Route("/health", health, methods=["GET"])])
