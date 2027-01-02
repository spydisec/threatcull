# SPDX-License-Identifier: AGPL-3.0-only
"""The Allowlist page: add, import and remove entries and mark your own network."""

from __future__ import annotations

import sqlite3
from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from pydantic import ValidationError
from starlette.responses import RedirectResponse, Response

from threatcull.clock import utcnow
from threatcull.home_detect import public_ip_candidate, split_covered
from threatcull.listfile import MAX_BYTES, parse_list_file, summary
from threatcull.store.allowlist import (
    AllowlistEntry,
    add_entry,
    builtin_entries,
    import_entries,
    operator_entries,
    remove_entry,
    set_mine,
)
from threatcull.store.errors import NotFoundError
from threatcull.store.sources import list_sources
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.routes._pages_common import read_upload, validation_message
from threatcull.web.schemas import AllowlistEntryIn
from threatcull.web.services import web_services
from threatcull.web.session import flash
from threatcull.web.templating import render, render_fragment

router = APIRouter()


def _allowlist_context(conn: sqlite3.Connection) -> dict[str, Any]:
    builtin_counts = Counter(entry.origin for entry in builtin_entries(conn))
    return {
        "operator_entries": operator_entries(conn),
        "allowlist_sources": list_sources(conn, role="allowlist"),
        "builtin_counts": builtin_counts,
        "candidates": None,
        "list_max_bytes": MAX_BYTES,
    }


@router.get("/allowlist")
def allowlist_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    return render(request, "allowlist.html", _allowlist_context(conn))


def _allowlist_error(
    request: Request,
    conn: sqlite3.Connection,
    message: str,
    *,
    value: str = "",
    note: str = "",
    mine: bool = False,
    import_failed: bool = False,
    status_code: int,
) -> Response:
    context = _allowlist_context(conn)
    context.update({"error": message, "value": value, "note": note, "mine": mine})
    context["import_failed"] = import_failed
    return render(request, "allowlist.html", context, status_code=status_code)


def _add_new_entry(conn: sqlite3.Connection, value: str, note: str, mine: bool) -> AllowlistEntry:
    """Add a value not yet on the Allowlist; ``ValueError`` with the message to show."""
    if not value.strip():
        raise ValueError("Enter a value.")
    try:
        payload = AllowlistEntryIn(value=value, note=note, mine=mine)
    except ValidationError as exc:
        raise ValueError(validation_message(exc)) from exc
    return add_entry(
        conn, payload.value, payload.note, mine=payload.mine, now=utcnow(), replace=False
    )


@router.post("/allowlist", dependencies=[Depends(check_csrf)])
def add_allowlist_entry_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    *,
    # Defaults to "" (not required): FastAPI treats an empty *required* Form
    # field as missing (a 422), which would bypass our own inline 400 for an
    # empty value.
    value: Annotated[str, Form()] = "",
    note: Annotated[str, Form()] = "",
    mine: Annotated[bool, Form()] = False,
) -> Response:
    """Add one entry. A value already on the Allowlist is refused, not overwritten.

    With htmx (a Detect candidate's Add button) the answer is that candidate's row,
    status 200, so the other candidates stay on the page.
    """
    htmx = request.headers.get("HX-Request") == "true"
    try:
        entry = _add_new_entry(conn, value, note, mine)
    except ValueError as exc:
        if htmx:
            return render_fragment(
                request, "_allowlist_candidate_row.html", {"value": value, "error": str(exc)}
            )
        return _allowlist_error(
            request, conn, str(exc), value=value, note=note, mine=mine, status_code=400
        )
    if htmx:
        return render_fragment(
            request, "_allowlist_candidate_row.html", {"value": entry.value, "mine": entry.mine}
        )
    flash(request, f"Added {entry.value} to the allowlist.")
    return RedirectResponse("/allowlist", status_code=303)


@router.post("/allowlist/import", dependencies=[Depends(check_csrf)])
def import_allowlist_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    file: Annotated[UploadFile | None, File()] = None,
    mine: Annotated[bool, Form()] = False,
) -> Response:
    try:
        lines = parse_list_file(read_upload(file, MAX_BYTES))
    except ValueError as exc:
        return _allowlist_error(request, conn, str(exc), import_failed=True, status_code=400)
    flash(request, summary(import_entries(conn, lines, mine=mine, now=utcnow())))
    return RedirectResponse("/allowlist", status_code=303)


@router.post("/allowlist/remove", dependencies=[Depends(check_csrf)])
def remove_allowlist_entry_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    value: Annotated[str, Form()] = "",
) -> Response:
    try:
        remove_entry(conn, value)
    except ValueError as exc:
        return _allowlist_error(request, conn, str(exc), status_code=400)
    except NotFoundError as exc:
        # Gone already (another tab, a double click): say so on a fresh page.
        flash(request, f"{exc}.")
    return RedirectResponse("/allowlist", status_code=303)


@router.post("/allowlist/mine", dependencies=[Depends(check_csrf)])
def set_mine_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    value: Annotated[str, Form()] = "",
    mine: Annotated[bool, Form()] = False,
) -> Response:
    """Flag an entry as your own network (or clear the flag)."""
    try:
        set_mine(conn, value, mine)
    except ValueError as exc:
        return _allowlist_error(request, conn, str(exc), status_code=400)
    except NotFoundError as exc:
        # Gone already (another tab, a double click): say so on a fresh page.
        flash(request, f"{exc}.")
    return RedirectResponse("/allowlist", status_code=303)


@router.post("/allowlist/detect", dependencies=[Depends(check_csrf)])
def detect_mine_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    """Show this host's public addresses as candidates; never adds anything itself."""
    context = _allowlist_context(conn)
    found = web_services(request).home_detector(extra_hosts=_request_hosts(request))
    context["candidates"], context["covered_count"] = split_covered(found, operator_entries(conn))
    return render(request, "allowlist.html", context)


@router.post("/allowlist/detect-public", dependencies=[Depends(check_csrf)])
def detect_public_ip_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    """Ask api.ipify.org for the public IP: only ever on this explicit request."""
    context = _allowlist_context(conn)
    public, candidate = public_ip_candidate(
        web_services(request).public_ip_fetcher_factory(), existing=operator_entries(conn)
    )
    if public is None:
        context["public_ip_failed"] = True
    else:
        context["candidates"] = [candidate] if candidate is not None else []
        context["public_ip"] = public
    return render(request, "allowlist.html", context)


def _request_hosts(request: Request) -> list[str]:
    """The host this server was reached at, as a candidate (filtered like the rest)."""
    return [request.url.hostname] if request.url.hostname else []
