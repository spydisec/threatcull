# SPDX-License-Identifier: AGPL-3.0-only
"""The login session: every value the signed session cookie holds, and the secret that signs it."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Literal

from starlette.requests import Request

from threatcull.datadir import secret_key_path
from threatcull.web.csrf import csrf_tokens_match, new_csrf_token

SECRET_LENGTH = 32

# The cookie's keys. A signed-in user stays signed in across an upgrade only
# while these names stay the same.
_USER_KEY = "user"
_FINGERPRINT_KEY = "pwfp"
_CSRF_KEY = "csrf"
_FLASH_KEY = "flash"
_FLASH_TONE_KEY = "flash_tone"


def start_session(request: Request, user: str, fingerprint: str) -> None:
    """Sign ``user`` in: a fresh session with the user, the password
    fingerprint it logged in with and a new CSRF token."""
    request.session.clear()
    request.session[_USER_KEY] = user
    request.session[_FINGERPRINT_KEY] = fingerprint
    request.session[_CSRF_KEY] = new_csrf_token()


def end_session(request: Request) -> None:
    """Sign out: forget everything the session held."""
    request.session.clear()


def session_user(request: Request) -> str | None:
    """The username the session claims (not re-checked; for display only)."""
    user = request.session.get(_USER_KEY)
    return user if isinstance(user, str) else None


def session_fingerprint(request: Request) -> str | None:
    """The password fingerprint the session's user logged in with."""
    held = request.session.get(_FINGERPRINT_KEY)
    return held if isinstance(held, str) else None


def csrf_token(request: Request) -> str:
    """The session's CSRF token, creating one on first use."""
    token = request.session.get(_CSRF_KEY)
    if not isinstance(token, str) or not token:
        token = new_csrf_token()
        request.session[_CSRF_KEY] = token
    return token


def csrf_token_matches(request: Request, submitted: str | None) -> bool:
    """Whether ``submitted`` is the session's CSRF token; a session without one matches nothing."""
    expected = request.session.get(_CSRF_KEY)
    return csrf_tokens_match(expected if isinstance(expected, str) else None, submitted)


def flash(request: Request, message: str, *, tone: Literal["info", "warn"] = "info") -> None:
    """Queue a one-shot message for the next rendered page (Post/Redirect/Get).

    Stored in the signed session cookie; only our own fixed strings go here. ``warn``
    is for a request that did not do what was asked, such as a run already going.
    """
    request.session[_FLASH_KEY] = message
    if tone == "info":
        request.session.pop(_FLASH_TONE_KEY, None)
    else:
        request.session[_FLASH_TONE_KEY] = tone


def pop_flash(request: Request) -> str | None:
    """The queued flash message, removed from the session so it shows once."""
    message = request.session.pop(_FLASH_KEY, None)
    return message if isinstance(message, str) else None


def pop_flash_tone(request: Request) -> str:
    """The queued flash message's tone, ``info`` unless it was queued as a warning."""
    return "warn" if request.session.pop(_FLASH_TONE_KEY, None) == "warn" else "info"


def _read_key(path: Path) -> bytes | None:
    """Read an existing secret file, or ``None`` if it does not exist.

    A file that exists but isn't exactly ``SECRET_LENGTH`` bytes is never a
    partially-written or corrupted key silently accepted: it's a clear error.
    """
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    if len(data) != SECRET_LENGTH:
        raise ValueError(
            f"{path} is {len(data)} bytes, not the expected {SECRET_LENGTH}-byte secret "
            "(partially written or corrupted); delete it to regenerate, or restore a backup"
        )
    return data


def load_or_create_secret(data_dir: Path) -> bytes:
    """Return the per-install session secret, creating it (mode 0600) if missing.

    Safe under concurrent callers (threads or processes): the key is written in
    full to a uniquely-named temp file in ``data_dir`` (mode 0600 from creation,
    fsynced before anyone can see it), then published under its final name with
    ``os.link``, which fails rather than truncating/overwriting if another
    caller already published one. No reader can ever observe a file that
    exists but is only partially written.
    """
    path = secret_key_path(data_dir)
    existing = _read_key(path)
    if existing is not None:
        return existing

    data_dir.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_bytes(SECRET_LENGTH)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, secret)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        try:
            os.link(tmp_path, path)
        except FileExistsError:
            # Another caller published a key first; use theirs, not ours.
            published = _read_key(path)
            if published is None:  # pragma: no cover - only if it vanished again
                raise
            return published
    finally:
        tmp_path.unlink(missing_ok=True)
    return secret
