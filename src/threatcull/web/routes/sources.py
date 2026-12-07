# SPDX-License-Identifier: AGPL-3.0-only
"""The Sources page: enable or disable a Source, update the Catalog, add a custom Source
and set or remove a custom Source's key."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from pydantic import ValidationError
from starlette.responses import RedirectResponse, Response

from threatcull.catalog import CatalogError
from threatcull.catalog_update import active_catalog, apply_update, read_catalog_file
from threatcull.clock import ts, utcnow
from threatcull.fetcher import FetchError
from threatcull.health import frozen_source_ids, source_state
from threatcull.source_key import PLAIN_HTTP_WARNING, SourceKey, make_key, sent_unencrypted
from threatcull.store.db import transaction
from threatcull.store.errors import NotFoundError, PolicyError
from threatcull.store.settings import load_settings
from threatcull.store.source_keys import key_summaries, remove_source_key, set_source_key
from threatcull.store.sources import (
    Source,
    create_custom_source,
    get_source,
    list_sources,
    web_file_url_error,
)
from threatcull.store.sources import set_enabled as store_set_enabled
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.routes._pages_common import validation_message
from threatcull.web.schemas import CustomSourceIn
from threatcull.web.services import web_services
from threatcull.web.session import flash
from threatcull.web.templating import render, render_fragment

router = APIRouter()


@router.get("/sources")
def sources_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    add: bool = False,
) -> Response:
    """``?add=1`` opens the "Add your own list" form (linked from the Allowlist page)."""
    return _render_sources(request, conn, {"open_add": add})


def _next_fetches(request: Request) -> dict[str, str]:
    """Each enabled Source's next scheduled Fetch (stored-time format), if a scheduler runs."""
    scheduler = web_services(request).scheduler
    if scheduler is None:
        return {}
    return {source_id: ts(at) for source_id, at in scheduler.next_fetch_times().items()}


def _source_row_context(conn: sqlite3.Connection, sources: Sequence[Source]) -> dict[str, Any]:
    """What ``_source_row.html`` needs besides the Source: each one's state, Frozen flag
    and key summary (how the key is sent, never the key)."""
    settings, now = load_settings(conn), utcnow()
    return {
        "source_states": {s.id: source_state(s, now=now, settings=settings) for s in sources},
        "frozen_ids": frozenset(frozen_source_ids(sources, now=now, settings=settings)),
        "source_keys": key_summaries(conn),
        # The same rule as the flash message and the CLI warning use.
        "unencrypted_ids": frozenset(s.id for s in sources if sent_unencrypted(s.url)),
    }


def _render_sources(
    request: Request,
    conn: sqlite3.Connection,
    context: dict[str, Any],
    *,
    status_code: int = 200,
) -> Response:
    """The Sources page, with the Catalog in use shown in its Catalog card."""
    sources = list_sources(conn)
    page = {
        "sources": sources,
        "catalog": active_catalog(web_services(request).data_dir),
        "next_fetches": _next_fetches(request),
        **_source_row_context(conn, sources),
    }
    page.update(context)
    return render(request, "sources.html", page, status_code=status_code)


def _apply_enabled_change(
    request: Request,
    conn: sqlite3.Connection,
    source_id: str,
    enabled: bool,
) -> Response:
    """Shared body of the enable/disable handlers below.

    Without htmx: ``NotFoundError`` re-renders the full Sources page with the
    message (404), success is the usual ``303`` to ``/sources``.

    With htmx (``HX-Request``) the answer is always the Source's row, status
    ``200``: htmx swaps only 2xx bodies by default, and a full page can't go
    inside a ``<tr>``. An unknown Source gets a one-cell error row.
    """
    htmx = request.headers.get("HX-Request") == "true"
    try:
        source = store_set_enabled(conn, source_id, enabled)
    except NotFoundError as exc:
        if htmx:
            return render_fragment(
                request, "_source_row_missing.html", {"source_id": source_id, "error": str(exc)}
            )
        return _render_sources(
            request,
            conn,
            {"error": str(exc)},
            status_code=404,
        )
    web_services(request).notify_sources_changed()
    if htmx:
        return render_fragment(
            request,
            "_source_row.html",
            {
                "source": source,
                "next_fetches": _next_fetches(request),
                **_source_row_context(conn, [source]),
            },
        )
    return RedirectResponse("/sources", status_code=303)


@router.post("/sources/{source_id}/enable", dependencies=[Depends(check_csrf)])
def enable_source(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    source_id: str,
) -> Response:
    return _apply_enabled_change(request, conn, source_id, True)


@router.post("/sources/{source_id}/disable", dependencies=[Depends(check_csrf)])
def disable_source(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    source_id: str,
) -> Response:
    return _apply_enabled_change(request, conn, source_id, False)


@router.post("/sources/catalog/update", dependencies=[Depends(check_csrf)])
def update_catalog_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    """Download the newest Catalog from the ThreatCull repository and apply it."""
    download = web_services(request).catalog_downloader
    try:
        text = download()
    except (FetchError, CatalogError) as exc:
        return _catalog_error(request, conn, f"Could not download the Catalog: {exc}")
    return _apply_catalog(request, conn, text)


@router.post("/sources/catalog/upload", dependencies=[Depends(check_csrf)])
def upload_catalog_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    file: Annotated[UploadFile | None, File()] = None,
) -> Response:
    """Apply a Catalog file copied in by hand (for installs without internet access)."""
    if file is None or not file.filename:
        return _catalog_error(request, conn, "Choose a Catalog file.")
    try:
        text = read_catalog_file(file.file)
    except UnicodeDecodeError:
        return _catalog_error(request, conn, "The Catalog file is not UTF-8 text.")
    except CatalogError as exc:
        return _catalog_error(request, conn, _catalog_problem(exc))
    return _apply_catalog(request, conn, text)


def _apply_catalog(request: Request, conn: sqlite3.Connection, text: str) -> Response:
    try:
        report = apply_update(conn, web_services(request).data_dir, text)
    except ValueError as exc:  # CatalogError and pydantic's ValidationError
        return _catalog_error(request, conn, _catalog_problem(exc))
    if not report.up_to_date:
        web_services(request).notify_sources_changed()
    flash(request, report.summary())
    return RedirectResponse("/sources", status_code=303)


def _catalog_problem(exc: ValueError) -> str:
    if isinstance(exc, ValidationError):
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        return f"The Catalog has an invalid Source ({where}: {first['msg']})."
    return f"The Catalog was not applied: {exc}."


def _catalog_error(request: Request, conn: sqlite3.Connection, message: str) -> Response:
    return _render_sources(request, conn, {"catalog_error": message}, status_code=400)


@router.post("/sources/custom", dependencies=[Depends(check_csrf)])
def add_custom_source_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    *,
    name: Annotated[str, Form()],
    url: Annotated[str, Form()],
    kind: Annotated[str, Form()],
    id: Annotated[str, Form()] = "",
    role: Annotated[str, Form()] = "blocklist",
    format: Annotated[str, Form()] = "plain",
    category: Annotated[str, Form()] = "malicious",
    csv_column: Annotated[int, Form()] = 0,
    json_keys: Annotated[str, Form()] = "",
    key_send_as: Annotated[str, Form()] = "",
    key_name: Annotated[str, Form()] = "",
    key_secret: Annotated[str, Form()] = "",
) -> Response:
    keys = tuple(key.strip() for key in json_keys.split(",") if key.strip())
    try:
        payload = CustomSourceIn(
            id=id,
            name=name.strip(),
            url=url.strip(),
            role=role,
            format=format,
            kind=kind,
            category=category,
            csv_column=csv_column,
            json_keys=keys,
        )
    except ValidationError as exc:
        return _render_sources(
            request,
            conn,
            {"custom_error": validation_message(exc)},
            status_code=400,
        )
    refusal = web_file_url_error(payload.url, web_services(request).data_dir)
    if refusal is not None:
        return _render_sources(
            request,
            conn,
            {"custom_error": refusal},
            status_code=400,
        )
    try:
        # The key section is optional; once a name or a key is typed there, both are needed.
        wants_key = bool(key_name.strip() or key_secret.strip())
        source_key = make_key(key_send_as, key_name, key_secret) if wants_key else None
        with transaction(conn):  # the Source and its key, or neither
            source = create_custom_source(
                conn,
                source_id=payload.id or None,
                name=payload.name,
                url=payload.url,
                fmt=payload.format,
                kind=payload.kind,
                category=payload.category,
                csv_column=payload.csv_column,
                json_keys=payload.json_keys,
                role=payload.role,
                enabled=True,  # a Source added from the web is enabled in the same step
            )
            if source_key is not None:
                set_source_key(conn, source.id, source_key, now=utcnow())
    except (ValueError, PolicyError) as exc:
        return _render_sources(
            request,
            conn,
            {"custom_error": str(exc)},
            status_code=400,
        )
    web_services(request).notify_sources_changed()
    list_name = "Allowlist" if payload.role == "allowlist" else "blocklist"
    warning = (
        f" Warning: {PLAIN_HTTP_WARNING}."
        if source_key is not None and sent_unencrypted(payload.url)
        else ""
    )
    flash(
        request,
        f"Added {payload.name} as a {list_name} Source. "
        f"ThreatCull fetches it at the next scheduled run, or click Run now.{warning}",
    )
    return RedirectResponse("/sources", status_code=303)


@router.post("/sources/{source_id}/key", dependencies=[Depends(check_csrf)])
def set_source_key_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    source_id: str,
    *,
    send_as: Annotated[str, Form()],
    name: Annotated[str, Form()],
    secret: Annotated[str, Form()],
) -> Response:
    """Set or replace a custom Source's key. The page never shows the key again."""
    try:
        key: SourceKey = make_key(send_as, name, secret)
        set_source_key(conn, source_id, key, now=utcnow())
        url = get_source(conn, source_id).url
    except NotFoundError as exc:
        return _render_sources(request, conn, {"error": str(exc)}, status_code=404)
    except (ValueError, PolicyError) as exc:
        return _render_sources(
            request, conn, {"error": f"Key not saved for {source_id}: {exc}"}, status_code=400
        )
    warning = f" Warning: {PLAIN_HTTP_WARNING}." if sent_unencrypted(url) else ""
    flash(request, f"Saved the key for {source_id}. The next Fetch sends it.{warning}")
    return RedirectResponse("/sources", status_code=303)


@router.post("/sources/{source_id}/key/remove", dependencies=[Depends(check_csrf)])
def remove_source_key_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    source_id: str,
) -> Response:
    if not remove_source_key(conn, source_id):
        return _render_sources(
            request, conn, {"error": f"{source_id} has no key to remove"}, status_code=404
        )
    flash(request, f"Removed the key of {source_id}.")
    return RedirectResponse("/sources", status_code=303)
