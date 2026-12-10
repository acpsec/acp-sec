"""Strip credentials out of user-supplied URLs before they are stored or served.

A URL a caller submits — or one the scanner was redirected to — can carry
secrets: ``user:pass@`` userinfo, ``?apikey=`` style query strings, tokens in
the fragment. Only ``scheme://host[:port]/path`` is kept.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

_URL_IN_TEXT_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")


def clean_url(url: str) -> str:
    """``scheme://host[:port]/path`` of ``url`` — userinfo, query and fragment
    dropped. A scheme-less value is read as https, as the scanner fetches it."""
    s = (url or "").strip()
    if not s:
        return ""
    if "://" not in s:
        s = "https://" + s
    try:
        parts = urlsplit(s)
    except ValueError:  # e.g. an unterminated IPv6 literal — cut textually
        scheme, _, rest = re.split(r"[?#]", s, maxsplit=1)[0].partition("://")
        netloc, slash, path = rest.partition("/")
        return f"{scheme}://{netloc.rsplit('@', 1)[-1]}{slash}{path}"
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def scrub_urls_in_text(text: str) -> str:
    """``text`` with every embedded URL passed through :func:`clean_url`."""
    return _URL_IN_TEXT_RE.sub(lambda m: clean_url(m.group(0)), text)


def scrub_scan_result(data: Any) -> Any:
    """Clean every URL in a scan result (nested dicts/lists), in place; returns ``data``."""
    items = data.items() if isinstance(data, dict) else enumerate(data) if isinstance(data, list) else ()
    for key, value in list(items):
        if isinstance(value, str):
            data[key] = scrub_urls_in_text(value)
        else:
            scrub_scan_result(value)
    return data
