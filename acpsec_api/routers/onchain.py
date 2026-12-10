"""On-chain router.

Contract-identical port from dashboard/serve.py, gated by the reusable
``require_scanner_access`` dependency (SSRF/RPC-abuse protection), then rate
limited per client (``acpsec_api.rate_limit``; 429 when exceeded):
    - POST /api/onchain/check (2.6) — best-effort Base-mainnet ACP registration

Read-only: hits public Base RPC and returns the result. No state writes. The
checker is injected via ``get_onchain_checker`` so tests can mock it — the suite
never makes a live RPC call.
"""

from __future__ import annotations

import os
from typing import Any, Callable, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from acpsec_api.concurrency import slot
from acpsec_api.deps import get_onchain_checker
from acpsec_api.errors import log_detail
from acpsec_api.rate_limit import rate_limited
from acpsec_api.scanner_auth import require_scanner_access
from acpsec_api.utils import is_json_request

router = APIRouter()


@router.post("/api/onchain/check")
async def onchain_check(
    request: Request,
    _gate: None = Depends(require_scanner_access),
    _limit: None = Depends(rate_limited("onchain_check")),  # after the gate: 401s cost nothing
    checker: Optional[Callable[..., dict]] = Depends(get_onchain_checker),
) -> Any:
    """Best-effort on-chain ACP registration check.

    Request body: { "wallet": "0x…" }
    Returns: { ok, data: { contract, wallet, registered, log_count, ... } }.

    ``registered`` is True (log found), False (no log in the scanned window), or
    None (RPC failed / malformed wallet — inconclusive). The handler does no
    wallet-format validation; the checker validates internally and never raises.
    """
    if not is_json_request(request):
        return JSONResponse(
            {"error": "Content-Type must be application/json"}, status_code=415
        )
    payload = await request.json()
    wallet = (payload.get("wallet") or "").strip()
    if not wallet:
        return JSONResponse(
            {"ok": False, "error": "'wallet' is required"}, status_code=422
        )

    if checker is None:
        return JSONResponse(
            {"ok": False, "error": "acpsec.onchain not available"}, status_code=503
        )

    rpc_url = os.environ.get("BASE_RPC_URL", "").strip() or None
    with slot("onchain"):  # blocking RPC: threadpool, capped
        result = await run_in_threadpool(checker, wallet, rpc_url=rpc_url)
    # The engine's error is exception text (CLI-friendly); only its own
    # invalid-wallet message is client-safe — anything else is logged, not returned.
    err = result.get("error") if isinstance(result, dict) else None
    if err and not str(err).startswith("invalid wallet address"):
        log_detail("on-chain check", err)
        result["error"] = "on-chain check failed (RPC unavailable)"
    return {"ok": True, "data": result}
