"""B20 Trust Score router — ``POST /api/b20/scan`` (Task 7.1b).

Merges the standalone ``acp-sec-b20`` HTTP surface into acpsec_api so the B20
scanner shares a single origin (no second Railway service). The scan logic is a
verbatim port of ``acp_sec_b20.api.scan`` — same validation, same error codes,
same ``ScanResult.to_dict()`` body — with two deliberate changes:

- **GET → POST.** The standalone endpoint was ``GET /scan?address&chain_id``;
  here it is ``POST /api/b20/scan`` with a JSON body, matching acpsec_api's other
  scan endpoints. The *response* body is byte-identical; only the method + input
  location differ (documented in ``docs/b20-endpoint-schema.md``).
- Handler is **sync ``def``** so FastAPI runs it in the threadpool — the scan is
  RPC-bound (blocking urllib), so it must not run on the event loop.

The three ``get_*`` providers are the injection seams: tests override them via
``app.dependency_overrides`` so the suite never touches the network.

Not token-gated (public), so both endpoints are rate limited per client
(``acpsec_api.rate_limit``: 429) and hold a ``concurrency.slot("b20")`` while
their RPC runs (503 when the cap is full).
"""

from __future__ import annotations

import re
from typing import Callable

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from acpsec_api.b20.engine import assess
from acpsec_api.concurrency import slot
from acpsec_api.errors import log_detail
from acpsec_api.rate_limit import rate_limited
from acpsec_api.b20.preflight import preflight
from acpsec_api.b20.reader import B20Unavailable, read_token
from acpsec_api.b20.rpc import RpcClient

router = APIRouter()

SUPPORTED_CHAINS = (8453, 84532)
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


# --- Injectable dependency providers (overridden in tests) ----------------
def get_read_fn() -> Callable:
    return read_token


def get_scorer() -> Callable:
    return assess


def get_rpc_factory() -> Callable:
    return RpcClient


def get_preflight_fn() -> Callable:
    return preflight


class B20ScanRequest(BaseModel):
    address: str
    chain_id: int


class PreflightRequest(BaseModel):
    # `from` is a Python keyword -> field `from_addr` with alias "from".
    model_config = ConfigDict(populate_by_name=True)
    token: str
    chain_id: int
    from_addr: str = Field(alias="from")
    to: str
    amount: str   # decimal string (uint256 can exceed JS safe-int); parsed to int


def _error(status: int, error: str, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error, "detail": detail})


def _rpc_unavailable(chain_id: int) -> JSONResponse:
    # The exception (provider URL, host, key) is logged by the caller, never returned.
    return _error(503, "rpc_unreachable", f"RPC for chain {chain_id} is unavailable.")


def _rpc_never_answered(rpc) -> bool:
    return getattr(rpc, "attempts", 0) > 0 and not getattr(rpc, "any_response", True)


def _no_response(chain_id: int) -> JSONResponse:
    return _error(503, "rpc_unreachable", f"chain {chain_id} RPC returned no response to any call.")


@router.post("/api/b20/scan")
def b20_scan(
    body: B20ScanRequest,
    _limit: None = Depends(rate_limited("b20_scan")),
    read_fn=Depends(get_read_fn),
    scorer=Depends(get_scorer),
    rpc_factory=Depends(get_rpc_factory),
):
    address = body.address
    chain_id = body.chain_id

    if not _ADDRESS_RE.match(address or ""):
        return _error(
            400, "invalid_address", f"{address!r} is not a 0x-prefixed 40-hex address."
        )
    if chain_id not in SUPPORTED_CHAINS:
        return _error(
            400,
            "unsupported_chain",
            f"chain_id {chain_id} is not one of {list(SUPPORTED_CHAINS)}.",
        )

    with slot("b20"):  # RPC-bound; this sync handler already runs in the threadpool
        try:
            rpc = rpc_factory(chain_id)
        except Exception as exc:  # noqa: BLE001
            log_detail(f"b20 rpc init (chain {chain_id})", exc)
            return _rpc_unavailable(chain_id)

        # Definitive negative (not a B20 token / not initialized / feature off) —
        # unless the RPC never answered, in which case "not a B20" is unknown.
        try:
            inputs = read_fn(address, chain_id, rpc=rpc)
        except B20Unavailable as exc:
            if _rpc_never_answered(rpc):
                return _no_response(chain_id)
            return _error(400, "not_b20", str(exc))

        # Entirely unreachable (no response to any call) vs reachable-but-unrated.
        if _rpc_never_answered(rpc):
            return _no_response(chain_id)

        return scorer(inputs).to_dict()


@router.post("/api/b20/preflight")
def b20_preflight(
    body: PreflightRequest,
    _limit: None = Depends(rate_limited("b20_preflight")),
    preflight_fn=Depends(get_preflight_fn),
    rpc_factory=Depends(get_rpc_factory),
):
    """Point-in-time transfer-authorization verdict. See docs/b20-preflight-design-v1.md."""
    for label, addr in (("token", body.token), ("from", body.from_addr), ("to", body.to)):
        if not _ADDRESS_RE.match(addr or ""):
            return _error(
                400, "invalid_address", f"{label} {addr!r} is not a 0x-prefixed 40-hex address."
            )
    if body.chain_id not in SUPPORTED_CHAINS:
        return _error(
            400, "unsupported_chain",
            f"chain_id {body.chain_id} is not one of {list(SUPPORTED_CHAINS)}.",
        )
    try:
        amount = int(body.amount)
        if amount < 0:
            raise ValueError
    except (TypeError, ValueError):
        return _error(
            400, "invalid_amount", f"amount {body.amount!r} is not a non-negative integer."
        )

    with slot("b20"):
        try:
            rpc = rpc_factory(body.chain_id)
        except Exception as exc:  # noqa: BLE001
            log_detail(f"b20 rpc init (chain {body.chain_id})", exc)
            return _rpc_unavailable(body.chain_id)

        return preflight_fn(
            body.token, body.chain_id, body.from_addr, body.to, amount, rpc=rpc
        ).to_dict()
