# SPDX-License-Identifier: AGPL-3.0-only
"""FastAPI dependencies shared across routes."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from secrets import compare_digest
from typing import Annotated
from urllib.parse import unquote, urlparse

from fastapi import Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from threatcull.clock import utcnow
from threatcull.datadir import imports_dir
from threatcull.store.api_tokens import verify_api_token
from threatcull.store.db import open_database
from threatcull.store.users import password_fingerprint
from threatcull.web.csrf import CSRF_FORM_FIELD, CSRF_HEADER, CsrfError, csrf_token_matches
from threatcull.web.services import web_services

SESSION_USER_KEY = "user"
SESSION_FINGERPRINT_KEY = "pwfp"
_FORM_TYPES = ("application/x-www-form-urlencoded", "multipart/form-data")
_API_PREFIX = "/api/"


def is_api_path(path: str) -> bool:
    """Whether ``path`` belongs to the JSON API, which answers errors as JSON.

    Every API route lives under ``/api/``; the rest of the app serves HTML.
    """
    return path.startswith(_API_PREFIX)


def web_file_url_error(url: str, data_dir: Path) -> str | None:
    """Why a ``file://`` Source URL is refused from the web UI; ``None`` if allowed.

    A logged-in web user must not turn ThreatCull into a reader of arbitrary
    server files, so web-added ``file://`` Sources are confined to
    ``<data-dir>/imports/``: the path is resolved (``..`` and symlinks
    followed) and must land strictly inside that directory. Other schemes
    are not this function's business (``None``). The CLI keeps full
    ``file://`` access; whoever runs it already has the shell.
    """
    if not url.lower().startswith("file:"):
        return None
    imports = imports_dir(data_dir).resolve()
    refusal = (
        f"file:// Sources added here must be files under {imports}/ "
        "(copy the file there; the CLI can use any path)"
    )
    parsed = urlparse(url)
    if parsed.netloc not in ("", "localhost"):
        return refusal
    target = Path(unquote(parsed.path)).resolve()
    if target == imports or not target.is_relative_to(imports):
        return refusal
    return None


def get_conn(request: Request) -> Iterator[sqlite3.Connection]:
    """Open one database connection for this request, closed after the response."""
    conn = open_database(web_services(request).data_dir)
    try:
        yield conn
    finally:
        conn.close()


def session_user(request: Request) -> str | None:
    """The username the session claims (not re-checked; for display only)."""
    user = request.session.get(SESSION_USER_KEY)
    return user if isinstance(user, str) else None


def current_user(request: Request, conn: sqlite3.Connection) -> str | None:
    """The logged-in username, or ``None``.

    The session's user counts only while it still exists with the password it
    logged in with: a session whose user was deleted, or whose password changed
    since login, is cleared. Routes that answer logged-out requests call this
    directly; the others depend on ``require_user``.
    """
    user = session_user(request)
    if user is None:
        return None
    expected = password_fingerprint(conn, user)
    held = request.session.get(SESSION_FINGERPRINT_KEY)
    if expected is None or not isinstance(held, str) or not compare_digest(expected, held):
        request.session.clear()
        return None
    return user


class LoginRequiredError(Exception):
    """Raised by ``require_user``; ``app.py`` turns it into a ``303`` to ``/login``."""


def require_user(request: Request, conn: Annotated[sqlite3.Connection, Depends(get_conn)]) -> str:
    """HTML pages: the logged-in username, or a ``303`` to ``/login``."""
    user = current_user(request, conn)
    if user is None:
        raise LoginRequiredError
    return user


_BEARER_STATE = "bearer_auth"


@dataclass(frozen=True)
class _BearerAuth:
    """What an ``/api/`` request's ``Authorization: Bearer`` header says."""

    sent: bool  # a bearer token was sent: it alone decides, never the session
    user: str | None  # the token's user; ``None`` if absent or invalid


def _bearer_credential(request: Request) -> str | None:
    """The token from ``Authorization: Bearer <token>`` (``""`` if malformed), else ``None``.

    Any other ``Authorization`` scheme is ignored.
    """
    header = request.headers.get("authorization")
    if header is None:
        return None
    scheme, _, credential = header.partition(" ")
    if scheme.lower() != "bearer":
        return None
    credential = credential.strip()
    return credential if credential and " " not in credential else ""


def _bearer_auth(request: Request, conn: sqlite3.Connection) -> _BearerAuth:
    """Check an ``/api/`` request's bearer token, once per request.

    HTML pages never accept a bearer token: for them this always reports
    none sent. The result is cached on the request, so ``check_csrf`` and
    ``require_api_user`` share one verification (and one ``last_used_at``).
    """
    if not is_api_path(request.url.path):
        return _BearerAuth(sent=False, user=None)
    cached = getattr(request.state, _BEARER_STATE, None)
    if isinstance(cached, _BearerAuth):
        return cached
    credential = _bearer_credential(request)
    if credential is None:
        result = _BearerAuth(sent=False, user=None)
    else:
        user = verify_api_token(conn, credential, now=utcnow()) if credential else None
        result = _BearerAuth(sent=True, user=user)
    setattr(request.state, _BEARER_STATE, result)
    return result


def require_api_user(
    request: Request, conn: Annotated[sqlite3.Connection, Depends(get_conn)]
) -> str:
    """``/api/`` routes: the API token's or session's username, or ``401`` JSON.

    A bearer token, when sent, decides alone: an invalid one is ``401`` even
    if the request also carries a valid session cookie.
    """
    bearer = _bearer_auth(request, conn)
    user = bearer.user if bearer.sent else current_user(request, conn)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return user


async def check_csrf(
    request: Request, conn: Annotated[sqlite3.Connection, Depends(get_conn)]
) -> None:
    """Every state-changing POST: ``403`` unless the session's CSRF token is sent.

    Accepted from the ``X-CSRF-Token`` header (API calls) or the ``csrf`` form
    field (HTML forms). Origin/Referer are deliberately never consulted. An
    ``/api/`` request authenticated by a valid ``Authorization: Bearer`` API
    token is exempt (CSRF only protects cookie sessions); an invalid one is
    ``401``, and so is a logged-out ``/api/`` request (before any CSRF check).
    An ``/api/`` request that fails gets JSON (``HTTPException``); any other
    request gets a rendered HTML page (``CsrfError``, handled in ``app.py``) —
    a form opened in another session shouldn't show the raw API error body.
    """
    is_api = is_api_path(request.url.path)
    # The checks below read (and may write) SQLite, which can wait up to the
    # busy timeout: run them in the threadpool, never on the event loop.
    bearer = await run_in_threadpool(_bearer_auth, request, conn)
    if bearer.user is not None:
        # Authenticated by a valid API token: no ambient credential (cookie)
        # is involved, so there is nothing for CSRF to protect.
        return
    if bearer.sent:
        # An invalid bearer token decides the request: never fall back to the
        # session (nor let the session's CSRF token rescue it).
        raise HTTPException(status_code=401, detail="authentication required")
    if is_api and await run_in_threadpool(current_user, request, conn) is None:
        # Logged out: say so (401) rather than blaming a missing CSRF token.
        raise HTTPException(status_code=401, detail="authentication required")
    submitted = request.headers.get(CSRF_HEADER)
    content_type = request.headers.get("content-type", "")
    if submitted is None and content_type.startswith(_FORM_TYPES):
        value = (await request.form()).get(CSRF_FORM_FIELD)
        submitted = value if isinstance(value, str) else None
    if csrf_token_matches(request.session, submitted):
        return
    if is_api:
        raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
    raise CsrfError
