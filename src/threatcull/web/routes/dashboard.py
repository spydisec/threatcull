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

# htmx stops polling when a response has this status (and still swaps the body).
HTMX_STOP_POLLING = 286

# The event the status line fires (HX-Trigger) when a run finished since the page
# rendered it; the dashboard body and the Runs page listen for it to refresh.
RUN_FINISHED_EVENT = "run-finished"


@router.get("/partials/dashboard")
def dashboard_fragment(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
) -> Response:
    """The dashboard body, swapped in every minute; an expired session gets the
    one-line notice (as the status line does), never the login page."""
    if current_user(request, conn) is None:
        return render_fragment(request, "_session_expired.html", status_code=HTMX_STOP_POLLING)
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


@router.get("/partials/status")
def status_fragment(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    seen: int | None = None,
) -> Response:
    """Run status for the dashboard; while a run is going it re-polls itself every 3 s.

    An expired session gets a one-line notice (status 286, so htmx stops
    polling) instead of the login page being swapped into the dashboard.
    ``seen`` is the newest Run id the page showed (0 while a run was going): once
    idle with a newer Run, the response fires ``run-finished`` so the page refreshes.
    """
    if current_user(request, conn) is None:
        return render_fragment(request, "_session_expired.html", status_code=HTMX_STOP_POLLING)
    context = run_status_context(conn, web_services(request))
    response = render_fragment(request, "_status.html", context)
    if seen is not None and not context["running"] and context["latest_run_id"] > seen:
        response.headers["HX-Trigger"] = RUN_FINISHED_EVENT
    return response
