"""User-supplied URLs are cleaned (no userinfo, query, fragment) before the
scanner uses them and before anything is stored or served.

Covers /api/scanner/scan (input, response, saved report, error body),
/api/scanner/bulk, GET /api/report/{id} (reports saved before this change) and
the per-visitor /api/score store. Engines are stubs — no network.
"""

from __future__ import annotations

import json

SECRET = "SEKRET-TOKEN-123"
DIRTY = f"https://user:pw@example.com/deep?apikey={SECRET}#access_token={SECRET}"


def _assert_clean(text: str) -> None:
    assert SECRET not in text
    assert "user:pw" not in text


class _EchoEngine:
    """Rated scan that echoes dirty URLs back — as a redirect target would."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def analyze_agent(self, url, agent_name="", scan_mode="root"):
        self.calls.append((url, agent_name))
        return {"ok": True, "error": None, "data": {
            "agent_name": agent_name,
            "scan_url": f"https://example.com/?session={SECRET}",
            "original_url": DIRTY,
            "verdict": f"Scanned {DIRTY}",
            "score_pct": 77,
            "controls": [{"ctrl": "AUTH-01", "severity": "LOW", "status": "pass",
                          "evidence": f"link {DIRTY}"}],
            "metadata": {"target_url": DIRTY, "original_url": DIRTY, "pages_probed": [DIRTY]},
            "token": {}, "_body_text_for_token": "",
        }}


class _FailingEngine:
    def analyze_agent(self, url, agent_name="", scan_mode="root"):
        return {"ok": False, "data": None, "error": f"could not fetch {DIRTY}"}


class _RaisingEngine:
    def analyze_agent(self, url, agent_name="", scan_mode="root"):
        raise RuntimeError(f"boom while fetching {DIRTY}")


def test_scanner_fetches_the_cleaned_url(scan_client) -> None:
    make = scan_client[0]
    engine = _EchoEngine()
    resp = make(engine).post("/api/scanner/scan", json={"url": DIRTY, "agent_name": DIRTY, "scan_mode": "exact"})
    assert resp.status_code == 200
    url, agent_name = engine.calls[0]
    assert url == "https://example.com/deep"
    _assert_clean(agent_name)


def test_scan_response_and_saved_report_hold_no_credentials(scan_client) -> None:
    make, lb_store, reports_dir = scan_client[:3]
    resp = make(_EchoEngine()).post("/api/scanner/scan", json={"url": DIRTY, "agent_name": "Acme"})
    assert resp.status_code == 200
    _assert_clean(resp.text)

    entry = next(a for a in lb_store.load()["agents"] if a["scan_host"] == "example.com")
    report = (reports_dir / f"{entry['id']}.json").read_text()
    _assert_clean(report)
    assert json.loads(report)["original_url"] == "https://example.com/deep"


def test_scan_error_body_holds_no_credentials(scan_client) -> None:
    make = scan_client[0]
    resp = make(_FailingEngine()).post("/api/scanner/scan", json={"url": DIRTY})
    assert resp.status_code == 422
    _assert_clean(resp.text)


def test_bulk_results_hold_no_credentials(scan_client) -> None:
    make = scan_client[0]
    ok = make(_EchoEngine()).post("/api/scanner/bulk", json={"usernames": ["acme"]})
    assert ok.status_code == 200
    _assert_clean(ok.text)

    failed = make(_RaisingEngine()).post("/api/scanner/bulk", json={"usernames": ["acme"]})
    assert failed.status_code == 200
    _assert_clean(failed.text)


def test_report_saved_before_the_fix_is_served_clean(leaderboard_client) -> None:
    client, _lb_store, reports_dir = leaderboard_client[:3]
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "acme.json").write_text(json.dumps({"agent_name": "Acme", "original_url": DIRTY}))
    resp = client.get("/api/report/acme")
    assert resp.status_code == 200
    _assert_clean(resp.text)
    assert resp.json()["data"]["original_url"] == "https://example.com/deep"


def test_uploaded_score_is_stored_and_served_without_credentials(isolated_client) -> None:
    client, _store = isolated_client
    upload = {"agent_name": DIRTY, "controls": [{"ctrl": "AUTH-01", "evidence": f"see {DIRTY}"}]}
    resp = client.post("/api/score", json=upload)
    assert resp.status_code == 200
    _assert_clean(resp.text)
    _assert_clean(client.get("/api/score").text)


def test_manual_score_is_stored_and_served_without_credentials(isolated_client) -> None:
    client, _store = isolated_client
    manual = {"agent_name": DIRTY, "controls": [{"ctrl": "AUTH-01", "score": 1, "max": 2}]}
    resp = client.post("/api/score/manual", json=manual)
    assert resp.status_code == 200
    _assert_clean(resp.text)
    _assert_clean(client.get("/api/score").text)
