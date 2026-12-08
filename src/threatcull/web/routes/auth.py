# SPDX-License-Identifier: AGPL-3.0-only
"""Login, logout and the favicon (public, like the login page)."""

from __future__ import annotations

import math
import sqlite3
import threading
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import FileResponse, RedirectResponse, Response

from threatcull.store.users import login_fingerprint
from threatcull.web.deps import check_csrf, get_conn
from threatcull.web.proxies import client_ip
from threatcull.web.services import web_services
from threatcull.web.session import end_session, start_session
from threatcull.web.templating import STATIC_DIR, render

router = APIRouter()

LOGIN_FAILED = "Wrong username or password."
LOGIN_BLOCKED = "Too many failed logins. Wait a few minutes, then try again."
LOGIN_BUSY = "Too many login attempts, try again shortly."

# Each Argon2 verify takes ~64 MiB and real CPU time: cap how many run at once
# process-wide, and wait only briefly for a free slot.
MAX_CONCURRENT_VERIFIES = 4
VERIFY_WAIT_SECONDS = 2.0


def new_verify_slots() -> threading.BoundedSemaphore:
    return threading.BoundedSemaphore(MAX_CONCURRENT_VERIFIES)


@router.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    """Browsers ask for /favicon.ico on pages without a <link rel="icon"> (raw files, JSON)."""
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


@router.get("/login")
def login_page(request: Request) -> Response:
    return render(request, "login.html", {"error": None, "username": ""})


def _login_refused(request: Request, message: str, username: str, retry_after: int) -> Response:
    return render(
        request,
        "login.html",
        {"error": message, "username": username},
        status_code=429,
        headers={"Retry-After": str(retry_after)},
    )


@router.post("/login", dependencies=[Depends(check_csrf)])
def login(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    username: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",  # empty default for a form field, not a credential
) -> Response:
    services = web_services(request)
    limiter = services.login_limiter
    slots = services.login_verify_slots
    ip = client_ip(request, services.trusted_proxies)
    # Reserve the attempt before verifying, so parallel requests can't overrun the limit.
    if not limiter.try_begin(ip):
        return _login_refused(request, LOGIN_BLOCKED, username, int(limiter.window_seconds))
    if not slots.acquire(timeout=VERIFY_WAIT_SECONDS):
        limiter.release(ip)
        return _login_refused(request, LOGIN_BUSY, username, math.ceil(VERIFY_WAIT_SECONDS))
    try:
        fingerprint = login_fingerprint(conn, username, password)
    finally:
        slots.release()
    if fingerprint is None:
        return render(
            request, "login.html", {"error": LOGIN_FAILED, "username": username}, status_code=401
        )
    limiter.succeeded(ip)
    start_session(request, username, fingerprint)
    return RedirectResponse("/", status_code=303)


@router.post("/logout", dependencies=[Depends(check_csrf)])
def logout(request: Request) -> Response:
    end_session(request)
    return RedirectResponse("/login", status_code=303)
