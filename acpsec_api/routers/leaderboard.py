"""Leaderboard router (Task 2.4).

Contract-identical port of the leaderboard read handlers in
dashboard/serve.py:
    GET  /api/leaderboard          open; sorted board with movement + rank
    GET  /api/report/{agent_id}    read-only full-scan report from REPORTS_DIR

Both are public. The former POST /api/leaderboard/auth was removed: the
session cookie it minted was never checked by any endpoint.

Scanner-side writes (_upsert_leaderboard_entry / _save_report) are Task 2.5 —
NOT ported here.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from acpsec_api.deps import get_leaderboard_store, get_reports_dir
from acpsec_api.errors import log_detail
from acpsec_api.leaderboard_store import LeaderboardStore
from acpsec_api.url_hygiene import scrub_scan_result

router = APIRouter()


@router.get("/api/leaderboard")
def get_leaderboard(
    store: LeaderboardStore = Depends(get_leaderboard_store),
) -> dict[str, Any]:
    """Return the leaderboard sorted by score descending.

    Each agent carries a derived `movement` field: 'up' | 'down' | 'same'
    based on score vs previous_score.

    INTENTIONAL PARITY DEVIATION: Flask 500s on agents with null scores
    (unhandled ``None > None`` TypeError). FastAPI handles this defensively by
    coercing null scores to 0. The deviation is deliberate: a crash is not a
    contract. See test_leaderboard_null_scores_handled.
    """
    board = store.load()
    agents = list(board.get("agents", []))

    for a in agents:
        # Defensive coercion (see docstring): null score/previous_score → 0.
        cur = a.get("score") or 0
        prev = a.get("previous_score")
        prev = cur if prev is None else prev
        if cur > prev:
            a["movement"] = "up"
        elif cur < prev:
            a["movement"] = "down"
        else:
            a["movement"] = "same"
        a["movement_delta"] = round(cur - prev)

    agents.sort(key=lambda a: a.get("score") or 0, reverse=True)
    for i, a in enumerate(agents, 1):
        a["rank"] = i

    return {
        "ok": True,
        "updated": board.get("updated", ""),
        "checks_per_scan": board.get("checks_per_scan", 38),
        "count": len(agents),
        "agents": agents,
    }


@router.get("/api/report/{agent_id}")
def get_report(
    agent_id: str, reports_dir: Path = Depends(get_reports_dir)
) -> Any:
    """Return the full scan breakdown for a leaderboard agent (read-only).

    Reports live in data/reports/{agent_id}.json — written scanner-side.
    404 with a friendly message when no report exists.
    """
    # Normalise to the entry-id charset [a-z0-9_] (ids are also report file names).
    safe_id = re.sub(r"[^a-z0-9_]", "", (agent_id or "").lower().replace("-", "_"))
    if not safe_id:
        return JSONResponse({"ok": False, "error": "invalid agent id"}, status_code=400)

    path = reports_dir / f"{safe_id}.json"  # read-only: never creates the directory
    if not path.exists():
        return JSONResponse(
            {
                "ok": False,
                "error": "report_not_found",
                "message": (
                    "Full report not available for this agent. "
                    "Re-scan it from the Scanner page for a detailed breakdown."
                ),
                "scan_url": "/scanner",
            },
            status_code=404,
        )

    try:
        # Reports saved before URL cleaning existed are cleaned on the way out too.
        data = scrub_scan_result(json.loads(path.read_text()))
        return {"ok": True, "data": data}
    except (OSError, ValueError) as exc:
        log_detail(f"report {safe_id}", exc)
        return JSONResponse({"ok": False, "error": "report_unreadable"}, status_code=500)
