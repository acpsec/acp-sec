"""/docs, /redoc and /openapi.json: available in development, 404 in production.

Production is the Railway production environment (``RAILWAY_ENVIRONMENT_NAME``,
the same predicate as the scanner gate's fail-closed mode). Checked per request.
"""

from __future__ import annotations

import pytest

DOC_PATHS = ("/docs", "/redoc", "/openapi.json")


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_are_served_outside_production(fastapi_client, path) -> None:
    resp = fastapi_client.get(path)
    assert resp.status_code == 200


def test_openapi_schema_lists_the_api_but_not_the_doc_routes(fastapi_client) -> None:
    paths = fastapi_client.get("/openapi.json").json()["paths"]
    assert "/api/health" in paths
    assert not set(DOC_PATHS) & set(paths)


@pytest.mark.parametrize("path", DOC_PATHS)
def test_docs_are_404_in_production(fastapi_client, monkeypatch, path) -> None:
    monkeypatch.setenv("RAILWAY_ENVIRONMENT_NAME", "production")
    resp = fastapi_client.get(path)
    assert resp.status_code == 404
    assert resp.json() == {"detail": "Not Found"}  # same body as any unknown route
