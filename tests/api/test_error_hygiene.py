"""Error responses carry a fixed message (or a coarse class) — never raw
exception text, stack traces, internal paths or hosts. The raw detail goes to
the server log with secrets redacted (``acpsec_api.errors.log_detail``).
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest
import requests
from fastapi.testclient import TestClient

from acpsec_api import scanner, scanner_lookup
from acpsec_api.b20 import reader
from acpsec_api.b20.reader import B20Unavailable
from acpsec_api.deps import get_onchain_checker
from acpsec_api.errors import failure_class, log_detail
from acpsec_api.main import app as fastapi_app
from acpsec_api.routers import b20

SECRET = "SEKRET-VALUE-123"
RAW = f"HTTPSConnectionPool(host='rpc.internal', port=443): /app/data/x.json key={SECRET}"
LEAKS = (SECRET, "rpc.internal", "/app/", "HTTPSConnectionPool", "Traceback")
ADDR = "0x" + "b2" * 20


def _assert_no_leak(text: str) -> None:
    for marker in LEAKS:
        assert marker not in text, marker


# --- helpers -----------------------------------------------------------------

def test_log_detail_redacts_secret_values_and_urls(monkeypatch, caplog) -> None:
    monkeypatch.setenv("B20_RPC_URL_8453", f"https://rpc.example/v2/{SECRET}")
    with caplog.at_level(logging.WARNING, logger="acpsec_api"):
        log_detail("b20 scan", RuntimeError(f"calling https://rpc.example/v2/{SECRET}?x=1 failed"))
    assert "b20 scan" in caplog.text
    assert "RuntimeError" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.parametrize(("exc", "expected"), [
    (requests.exceptions.ConnectTimeout(RAW), "timed out"),
    (TimeoutError(RAW), "timed out"),
    (requests.exceptions.SSLError(RAW), "TLS handshake failed"),
    (requests.exceptions.TooManyRedirects(RAW), "too many redirects"),
    (requests.exceptions.ConnectionError(RAW), "connection failed"),
    (ValueError(RAW), "request failed"),
])
def test_failure_class_is_coarse(exc, expected) -> None:
    assert failure_class(exc) == expected


# --- scanner engine ----------------------------------------------------------

def test_fetch_failure_warning_is_generic(monkeypatch) -> None:
    def boom(*_a, **_k):
        raise requests.exceptions.ConnectionError(RAW)

    monkeypatch.setattr(scanner, "guarded_get", boom)
    resp, soup, warn = scanner._fetch_website("https://site.example/")
    assert resp is None and soup is None
    assert warn == "Could not reach the site (connection failed)"


def test_fetch_failure_after_tls_retry_is_generic(monkeypatch) -> None:
    calls = []

    def flaky(*_a, **_k):
        calls.append(1)
        if len(calls) == 1:
            raise requests.exceptions.SSLError("cert")
        raise requests.exceptions.ConnectionError(RAW)

    monkeypatch.setattr(scanner, "guarded_get", flaky)
    _resp, _soup, warn = scanner._fetch_website("https://site.example/")
    assert warn == "Could not reach the site (connection failed)"


def test_lookup_instance_errors_are_generic(monkeypatch) -> None:
    def boom(*_a, **_k):
        raise requests.exceptions.ConnectionError(RAW)

    monkeypatch.setattr(scanner_lookup, "guarded_get", boom)
    result = scanner_lookup.scrape_x_profile("agentx")
    assert result["instance_errors"]
    assert {e["error"] for e in result["instance_errors"]} == {"connection failed"}
    _assert_no_leak(json.dumps(result))


# --- routers -------------------------------------------------------------------

class _RaisingEngine:
    def analyze_agent(self, url, agent_name="", scan_mode="root"):
        raise RuntimeError(RAW)


def test_bulk_item_error_is_generic(scan_client) -> None:
    resp = scan_client[0](_RaisingEngine()).post("/api/scanner/bulk", json={"usernames": ["acme"]})
    assert resp.status_code == 200
    assert resp.json()["results"][0]["error"] == "scan failed"
    _assert_no_leak(resp.text)


def test_unhandled_error_is_a_generic_500(scan_client) -> None:
    scan_client[0](_RaisingEngine())  # installs the engine override
    client = TestClient(fastapi_app, raise_server_exceptions=False)
    resp = client.post("/api/scanner/scan", json={"url": "https://site.example"})
    assert resp.status_code == 500
    assert resp.json() == {"ok": False, "error": "internal_error"}
    _assert_no_leak(resp.text)


def test_malformed_json_body_is_a_generic_400(fastapi_client) -> None:
    resp = fastapi_client.post(
        "/api/scanner/scan", content=b"{not json", headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 400
    assert resp.json() == {"ok": False, "error": "Request body is not valid JSON."}


def test_score_upload_with_malformed_json_is_generic(isolated_client) -> None:
    client, _store = isolated_client
    resp = client.post("/api/score", content=b"{not json", headers={"Content-Type": "application/json"})
    assert resp.status_code == 400
    assert resp.json() == {"error": "Request body is not valid JSON."}


@pytest.mark.parametrize("payload", [
    {"dimensions": [{"checks": [{"name": "no id"}]}]},  # KeyError
    {"dimensions": "not-a-list"},                        # AttributeError
])
def test_score_upload_with_a_malformed_report_is_generic(isolated_client, payload) -> None:
    client, _store = isolated_client
    resp = client.post("/api/score", json=payload)
    assert resp.status_code == 400
    assert resp.json() == {"error": "Malformed acpsec report JSON."}


def test_unreadable_report_is_generic(leaderboard_client) -> None:
    client, _lb, reports_dir = leaderboard_client[:3]
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "acme.json").write_text("{corrupt")
    resp = client.get("/api/report/acme")
    assert resp.status_code == 500
    assert resp.json() == {"ok": False, "error": "report_unreadable"}
    assert str(reports_dir) not in resp.text


@pytest.fixture
def b20_client():
    def make(*, read_fn, rpc_factory):
        fastapi_app.dependency_overrides[b20.get_read_fn] = lambda: read_fn
        fastapi_app.dependency_overrides[b20.get_rpc_factory] = lambda: rpc_factory
        return TestClient(fastapi_app)

    yield make
    for dep in (b20.get_read_fn, b20.get_rpc_factory):
        fastapi_app.dependency_overrides.pop(dep, None)


def _never_read(*_a, **_k):
    raise AssertionError("read_fn must not run")


@pytest.mark.parametrize("path,body", [
    ("/api/b20/scan", {"address": ADDR, "chain_id": 8453}),
    ("/api/b20/preflight", {"token": ADDR, "chain_id": 8453, "from": ADDR, "to": ADDR, "amount": "1"}),
])
def test_b20_rpc_init_failure_is_generic(b20_client, path, body) -> None:
    def boom(_cid):
        raise RuntimeError(RAW)

    resp = b20_client(read_fn=_never_read, rpc_factory=boom).post(path, json=body)
    assert resp.status_code == 503
    assert resp.json() == {"error": "rpc_unreachable", "detail": "RPC for chain 8453 is unavailable."}


def test_b20_unreachable_rpc_is_not_reported_as_not_b20(b20_client) -> None:
    # No response to any call -> the bytecode read failed, so "not a B20" is unknown.
    def read(_address, _chain_id, *, rpc=None):
        raise B20Unavailable("address is not a recognized B20 variant (byte[10])")

    rpc = SimpleNamespace(attempts=3, any_response=False)
    resp = b20_client(read_fn=read, rpc_factory=lambda _cid: rpc).post(
        "/api/b20/scan", json={"address": ADDR, "chain_id": 8453},
    )
    assert resp.status_code == 503
    assert resp.json()["error"] == "rpc_unreachable"


@pytest.mark.parametrize(("last_error", "kind", "expected"), [
    (f"rpc error: {{'code': -32600, 'message': 'range too wide, key {SECRET}'}}", "getlogs_range_cap",
     "Role reads unavailable: provider getLogs range cap."),
    ("http error: 429 Too Many Requests", None, "Role reads failed: rate limited (HTTP 429)"),
    ("http error: 403 Forbidden", None, "Role reads failed: HTTP 403"),
    (f"rpc error: {{'code': -32000, 'message': 'key {SECRET} over quota'}}", None, "Role reads failed: RPC error"),
    (f"URLError: <urlopen error [Errno 8] {RAW}>", None, "Role reads failed: RPC unreachable"),
    ("TimeoutError: timed out", None, "Role reads failed: timed out"),
    (None, None, "Role reads unavailable (no data from RPC)"),
])
def test_b20_read_diagnostics_are_classified(last_error, kind, expected) -> None:
    rpc = SimpleNamespace(last_error=last_error, last_error_kind=kind)
    assert reader._read_fail_reason(rpc, "Role reads") == expected


def test_onchain_rpc_failure_is_generic() -> None:
    def checker(wallet, rpc_url=None):
        return {"wallet": wallet, "registered": None, "error": f"RuntimeError: rpc error: {RAW}"}

    fastapi_app.dependency_overrides[get_onchain_checker] = lambda: checker
    try:
        resp = TestClient(fastapi_app).post("/api/onchain/check", json={"wallet": "0x" + "1" * 40})
    finally:
        fastapi_app.dependency_overrides.pop(get_onchain_checker, None)
    assert resp.status_code == 200
    assert resp.json()["data"]["error"] == "on-chain check failed (RPC unavailable)"
    _assert_no_leak(resp.text)


def test_onchain_invalid_wallet_message_is_kept() -> None:
    msg = "invalid wallet address (expected 0x… 40-hex)"
    fastapi_app.dependency_overrides[get_onchain_checker] = lambda: (lambda w, rpc_url=None: {"error": msg})
    try:
        resp = TestClient(fastapi_app).post("/api/onchain/check", json={"wallet": "nope"})
    finally:
        fastapi_app.dependency_overrides.pop(get_onchain_checker, None)
    assert resp.json()["data"]["error"] == msg

