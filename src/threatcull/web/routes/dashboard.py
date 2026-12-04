# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard page, its auto-refreshed body and the run status line it polls."""

from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from threatcull.clock import utcnow
from threatcull.web.dashboard import build_dashboard
from threatcull.web.deps import current_user, get_conn, require_user
from threatcull.web.services import web_services
from threatcull.web.status import run_status_context
from threatcull.web.templating import render, render_fragment

router = APIRouter()


@router.get("/partials/dashboard")
def dashboard_fragment(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    return render_fragment(
        request, "_dashboard_body.html", build_dashboard(conn, web_services(request), utcnow())
    )


@router.get("/")
def dashboard(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    return render(request, "dashboard.html", build_dashboard(conn, web_services(request), utcnow()))


# htmx stops polling when a response has this status (and still swaps the body).
HTMX_STOP_POLLING = 286


@router.get("/partials/status")
def status_fragment(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
) -> Response:
    """Run status for the dashboard; while a run is going it re-polls itself every 3 s.

    An expired session gets a one-line notice (status 286, so htmx stops
    polling) instead of the login page being swapped into the dashboard.
    """
    if current_user(request, conn) is None:
        return render_fragment(request, "_session_expired.html", status_code=HTMX_STOP_POLLING)
    return render_fragment(request, "_status.html", run_status_context(conn, web_services(request)))
