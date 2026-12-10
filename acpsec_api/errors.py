"""Client-safe error text.

Exception messages can carry internal hosts, file paths, provider keys or
library internals, so a response gets a fixed message (or the coarse class from
:func:`failure_class`) and the raw detail goes to the server log, with known
secret values and URLs redacted (:func:`log_detail`).
"""

from __future__ import annotations

import logging
import os

import requests

from acpsec.redact import redact_secrets

log = logging.getLogger("acpsec_api")

# Env vars whose values must never appear in a log line.
_SECRET_ENV = (
    "SCANNER_TOKEN",
    "LEADERBOARD_PASSWORD",
    "BASESCAN_API_KEY",
    "ANTHROPIC_API_KEY",
    "BASE_RPC_URL",
    "B20_RPC_URL_8453",
    "B20_RPC_URL_84532",
)


def log_detail(where: str, detail: object) -> None:
    """Log ``detail`` (an exception or text) for operators, secrets redacted."""
    text = f"{type(detail).__name__}: {detail}" if isinstance(detail, BaseException) else str(detail)
    secrets = [os.environ.get(name, "") for name in _SECRET_ENV]
    log.warning("%s: %s", where, redact_secrets(text, secrets=secrets))


def failure_class(exc: BaseException) -> str:
    """Coarse, client-safe description of a network failure."""
    if isinstance(exc, (requests.exceptions.Timeout, TimeoutError)):
        return "timed out"
    if isinstance(exc, requests.exceptions.SSLError):  # before ConnectionError: it is one
        return "TLS handshake failed"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "too many redirects"
    if isinstance(exc, (requests.exceptions.ConnectionError, ConnectionError)):
        return "connection failed"
    return "request failed"
