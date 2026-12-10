"""Scrub secrets out of error text before it is logged.

Used by the ACP provider bridge (acpsec.acp_provider); lives in the acpsec
package because the bridge must not import the API package.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

_URL_RE = re.compile(r"(https?://[^/\s?#'\"<>]+)[^\s'\"<>]*")
_KEY_VALUE_RE = re.compile(
    r"(?i)\b(api[_-]?key|apikey|key|token|secret|password|authorization)(\s*[=:]\s*)[^\s&'\",;]+"
)


def redact_secrets(text: str, secrets: Iterable[str] = ()) -> str:
    """Make error text safe for logs: drop known secret values, cut every URL
    down to scheme + host (paths and queries carry provider keys, e.g.
    ``/v2/<key>`` or ``?apikey=``), and mask ``key=value`` style pairs.
    Secrets shorter than 6 characters are ignored so they cannot wipe the text."""
    for secret in secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "[redacted]")
    text = _URL_RE.sub(r"\1/[redacted]", text)
    return _KEY_VALUE_RE.sub(r"\1\2[redacted]", text)
