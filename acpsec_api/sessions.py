"""Cookie flag helpers for the ``score_session`` cookie.

(The leaderboard session store that used to live here was removed with
POST /api/leaderboard/auth: its ``lb_session`` cookie was never checked.)
"""

from __future__ import annotations

import os

# Task 2.8 — cross-origin cookie flags (INTENTIONAL parity break from Flask).
# The frontend (Vercel) and API (Railway) are separate origins, so the session
# cookie must ride cross-origin requests: SameSite=None; Secure. Both are read
# at REQUEST time (not import) so tests / local dev can flip them per-request.
#
# Local-dev override (plain http://localhost can't set Secure cookies):
#   ACPSEC_COOKIE_SAMESITE=lax  ACPSEC_COOKIE_SECURE=false
_FALSEY = {"false", "0", "no", "off", ""}


def cookie_samesite() -> str:
    """SameSite flag for score_session — default 'none' (cross-origin production)."""
    return os.environ.get("ACPSEC_COOKIE_SAMESITE", "none").strip().lower() or "none"


def cookie_secure() -> bool:
    """Secure flag for score_session — default True (SameSite=None requires it)."""
    return os.environ.get("ACPSEC_COOKIE_SECURE", "true").strip().lower() not in _FALSEY
