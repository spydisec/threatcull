# SPDX-License-Identifier: AGPL-3.0-only
"""The Runs page: recent Runs, Run now and a forced Compile."""

from __future__ import annotations

import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Request
from starlette.responses import RedirectResponse, Response

from threatcull.store.runs import last_run, recent_runs
from threatcull.store.sources import list_sources
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.services import web_services
from threatcull.web.session import flash
from threatcull.web.status import run_status_context
from threatcull.web.templating import render

router = APIRouter()

RUNS_PAGE_LIMIT = 50
RUN_STARTED = "Run started."
ALREADY_RUNNING = "A run is already in progress."
FORCED_COMPILE_STARTED = "Forced Compile started. The status below shows when it finishes."


@router.get("/runs")
def runs_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    return render(request, "runs.html", _runs_context(request, conn))


def _runs_context(request: Request, conn: sqlite3.Connection) -> dict[str, Any]:
    # The status (with the newest Run id the next poll compares against) is read first:
    # a run that ends while the rest is read then still fires run-finished on that poll.
    status = run_status_context(conn, web_services(request))
    last_compile = last_run(conn, "compile")
    return {
        "runs": recent_runs(conn, RUNS_PAGE_LIMIT),
        "last_compile_status": last_compile.status if last_compile else None,
        "source_names": {source.id: source.name for source in list_sources(conn)},
        **status,
    }


@router.post("/runs/now", dependencies=[Depends(check_csrf)])
def run_now(
    request: Request,
    user: Annotated[str, Depends(require_user)],
) -> Response:
    started = web_services(request).runner.start_background()
    flash(request, RUN_STARTED if started else ALREADY_RUNNING, tone="info" if started else "warn")
    return RedirectResponse("/runs", status_code=303)


@router.post("/runs/compile-force", dependencies=[Depends(check_csrf)])
def compile_force(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    confirm: Annotated[bool, Form()] = False,
) -> Response:
    """Compile with ``force=True`` (overrides a blocked Shrink Guard); no Fetch."""
    if not confirm:
        context = _runs_context(request, conn)
        context["force_error"] = "Tick the confirm box to force a Compile."
        return render(request, "runs.html", context, status_code=400)
    started = web_services(request).runner.start_background(force=True, fetch=False)
    flash(
        request,
        FORCED_COMPILE_STARTED if started else ALREADY_RUNNING,
        tone="info" if started else "warn",
    )
    return RedirectResponse("/runs", status_code=303)
