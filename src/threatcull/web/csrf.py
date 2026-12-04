# SPDX-License-Identifier: AGPL-3.0-only
"""CSRF protection: a synchronizer token bound to the session, with no Origin or Referer checks."""

from __future__ import annotations

import secrets

# Where a request carries its token: the form field of an HTML form, or the
# header of an API call. session.py stores the token the session expects.
CSRF_FORM_FIELD = "csrf"
CSRF_HEADER = "X-CSRF-Token"


def new_csrf_token() -> str:
    """A fresh random CSRF token."""
    return secrets.token_urlsafe(32)


def csrf_tokens_match(expected: str | None, submitted: str | None) -> bool:
    """Constant-time check of a submitted token against the expected one.

    An empty or missing token on either side never matches.
    """
    if not expected or not submitted:
        return False
    return secrets.compare_digest(expected.encode(), submitted.encode())


class CsrfError(Exception):
    """Raised by ``check_csrf`` for a non-``/api/`` request; turned into a 403 page.

    A bearer-authenticated or other ``/api/`` request never raises this: those
    stay a plain ``HTTPException(403)`` (JSON), since CSRF only applies to
    cookie sessions in the first place.
    """
