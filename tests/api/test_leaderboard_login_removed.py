"""The leaderboard login is gone: it minted an ``lb_session`` cookie that no
endpoint ever checked, so LEADERBOARD_PASSWORD protected nothing.

The leaderboard and reports stay public; the cookie-flag env helpers live on
for the ``score_session`` cookie.
"""

from __future__ import annotations

from pathlib import Path

from acpsec_api.rate_limit import LIMITS

_PROD_SMOKE = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "prod-smoke.yml"


def test_leaderboard_auth_endpoint_is_gone(leaderboard_client, monkeypatch) -> None:
    monkeypatch.setenv("LEADERBOARD_PASSWORD", "s3cret")
    client = leaderboard_client[0]
    resp = client.post("/api/leaderboard/auth", json={"password": "s3cret"})
    assert resp.status_code == 404
    assert "lb_session" not in resp.headers.get("set-cookie", "")


def test_leaderboard_and_reports_need_no_session(leaderboard_client) -> None:
    client = leaderboard_client[0]
    assert client.get("/api/leaderboard").status_code == 200
    assert client.get("/api/report/nobody").status_code == 404  # public 404, not 401


def test_health_no_longer_reports_leaderboard_configured(fastapi_client, monkeypatch) -> None:
    monkeypatch.setenv("LEADERBOARD_PASSWORD", "pw")
    assert "leaderboard_configured" not in fastapi_client.get("/api/health").json()


def test_no_rate_limit_bucket_for_leaderboard_auth() -> None:
    assert "leaderboard_auth" not in LIMITS


def test_prod_smoke_does_not_require_leaderboard_configured() -> None:
    assert "leaderboard_configured" not in _PROD_SMOKE.read_text()


def test_score_session_cookie_honours_local_dev_flags(isolated_client, monkeypatch) -> None:
    # Moved from the lb_session tests: plain http://localhost needs Lax + not-Secure.
    monkeypatch.setenv("ACPSEC_COOKIE_SAMESITE", "lax")
    monkeypatch.setenv("ACPSEC_COOKIE_SECURE", "false")
    client, _store = isolated_client
    resp = client.post("/api/score/manual", json={"controls": [{"ctrl": "AUTH-01", "score": 1, "max": 2}]})
    cookie = resp.headers["set-cookie"].lower()
    assert "samesite=lax" in cookie
    assert "secure" not in cookie
