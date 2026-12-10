"""API docs router — /docs, /redoc, /openapi.json outside production only.

FastAPI's built-in doc routes are disabled (``main.py``) and re-added here so
production can be checked per request (``scanner_auth.is_production``, the
same predicate as the scanner gate's fail-closed mode). In production the
three paths answer exactly like an unknown route.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse

from acpsec_api.scanner_auth import is_production

router = APIRouter()


def _not_in_production() -> None:
    if is_production():
        raise HTTPException(status_code=404, detail="Not Found")


@router.get("/openapi.json", include_in_schema=False)
async def openapi_json(request: Request) -> JSONResponse:
    _not_in_production()
    return JSONResponse(request.app.openapi())


@router.get("/docs", include_in_schema=False)
async def swagger_ui(request: Request) -> HTMLResponse:
    _not_in_production()
    return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{request.app.title} — docs")


@router.get("/redoc", include_in_schema=False)
async def redoc(request: Request) -> HTMLResponse:
    _not_in_production()
    return get_redoc_html(openapi_url="/openapi.json", title=f"{request.app.title} — ReDoc")
