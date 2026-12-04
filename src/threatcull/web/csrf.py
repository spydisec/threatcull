# SPDX-License-Identifier: AGPL-3.0-only
"""CSRF protection: a synchronizer token bound to the session, with no Origin or Referer checks."""

from __future__ import annotations

import secrets
from collections.abc import MutableMapping
from typing import Any

CSRF_SESSION_KEY = "csrf"
CSRF_FORM_FIELD = "csrf"
CSRF_HEADER = "X-CSRF-Token"


def ensure_csrf_token(session: MutableMapping[str, Any]) -> str:
    """Return the session's CSRF token, creating one on first use."""
    token = session.get(CSRF_SESSION_KEY)
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def rotate_csrf_token(session: MutableMapping[str, Any]) -> str:
    """Replace the session's CSRF token (done on login)."""
    token = secrets.token_urlsafe(32)
    session[CSRF_SESSION_KEY] = token
    return token


def csrf_token_matches(session: MutableMapping[str, Any], submitted: str | None) -> bool:
    """Constant-time check of a submitted token against the session's one."""
    expected = session.get(CSRF_SESSION_KEY)
    if not isinstance(expected, str) or not expected or not submitted:
        return False
    return secrets.compare_digest(expected.encode(), submitted.encode())


class CsrfError(Exception):
    """Raised by ``check_csrf`` for a non-``/api/`` request; turned into a 403 page.

    A bearer-authenticated or other ``/api/`` request never raises this: those
    stay a plain ``HTTPException(403)`` (JSON), since CSRF only applies to
    cookie sessions in the first place.
    """
