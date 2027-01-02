# SPDX-License-Identifier: AGPL-3.0-only
"""The Sources page: enable or disable a Source, update the Catalog, add a custom Source,
set or remove a custom Source's key and say whether near-identical lists count as one."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
from threatcull.store.runs import Run, compile_history, last_run
from threatcull.store.settings import load_settings
from threatcull.store.source_keys import (
    key_summaries,
    remove_source_key,
    set_source_key,
    wanted_keys,
)
from threatcull.store.source_pairs import PairAnswer, answer_pair, list_pairs, load_groups
from threatcull.store.sources import (
    REMOVED_FROM_CATALOG_REASON,
    Source,
    create_custom_source,
    get_source,
    list_sources,
    web_file_url_error,
)
from threatcull.store.sources import set_enabled as store_set_enabled
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.schemas import CustomSourceIn
from threatcull.web.services import web_services
from threatcull.web.session import flash
from threatcull.web.templating import render, render_fragment

router = APIRouter()

_PROBLEMS_FIRST = {"failed": 0, "Stale": 1, "frozen": 2}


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
    """What ``_source_row.html`` needs besides the Source: each one's state, Frozen flag,
    key summary (how the key is sent, never the key) or the key an import left it waiting
    for, and whether the Catalog dropped it."""
    settings, now = load_settings(conn), utcnow()
    return {
        "source_states": {s.id: source_state(s, now=now, settings=settings) for s in sources},
        "frozen_ids": frozenset(frozen_source_ids(sources, now=now, settings=settings)),
        "source_keys": key_summaries(conn),
        "wanted_keys": wanted_keys(conn),
        "dropped_ids": frozenset(s.id for s in sources if _dropped(s)),
        # The same rule as the flash message and the CLI warning use.
        "unencrypted_ids": frozenset(s.id for s in sources if sent_unencrypted(s.url)),
    }


def _dropped(source: Source) -> bool:
    """A Catalog Source the Catalog no longer lists. Enabling it would not last: every
    Catalog sync disables it again."""
    return not source.custom and source.disabled_reason == REMOVED_FROM_CATALOG_REASON


def _row_link(source_id: str) -> str:
    """The Sources page scrolled to the Source's row."""
    return f"/sources#source-row-{source_id}"


@dataclass(frozen=True, slots=True)
class PairRow:
    """Two lists on the Sources page: an open question or a saved answer."""

    a: str
    b: str
    first: str  # Source name; the smaller list when a Compile recorded both sizes
    second: str
    answer: PairAnswer | None
    percent: int  # of the first list, rounded down; only an open question shows it
    counted_as_one: bool  # now, by this answer or another way
    would_join: str  # every list "Count as one" joins, when that is more than these two


def _pair_rows(conn: sqlite3.Connection, sources: Sequence[Source]) -> list[PairRow]:
    pairs = list_pairs(conn)
    if not pairs:
        return []
    names = {source.id: source.name for source in sources}
    groups = load_groups(conn)
    run = last_run(conn, "compile", statuses=("ok", "blocked"))
    latest = _list_sizes(run)
    history: list[dict[str, int]] | None = None
    rows: list[PairRow] = []
    for pair in pairs:
        first, second = pair.a, pair.b
        sizes = latest
        if pair.answer is None and not {first, second} <= sizes.keys():
            # The last Compile left a Stale list out: use the newest one that had both.
            if history is None:
                history = [_list_sizes(past) for past in reversed(compile_history(conn))]
            sizes = next((past for past in history if {first, second} <= past.keys()), {})
        if first in sizes and second in sizes and sizes[second] < sizes[first]:
            first, second = second, first
        as_one = groups.get(first) is not None and groups.get(first) == groups.get(second)
        rows.append(
            PairRow(
                a=pair.a,
                b=pair.b,
                first=names[first],
                second=names[second],
                answer=pair.answer,
                # The small addition keeps 0.94 * 100 from landing just under 94.
                percent=int((pair.overlap or 0.0) * 100 + 1e-9),
                counted_as_one=as_one,
                would_join="" if as_one else _would_join(pair.a, pair.b, groups, names),
            )
        )
    return rows


def _list_sizes(run: Run | None) -> dict[str, int]:
    """Entries per Source in a Compile; empty without Compile Stats."""
    if run is None or run.compile_stats is None:
        return {}
    return {sid: share.entries for sid, share in run.compile_stats.sources.items()}


def _would_join(a: str, b: str, groups: Mapping[str, str], names: Mapping[str, str]) -> str:
    """The names of every list that counts as one once ``a`` and ``b`` do, if over two."""
    joined = {groups.get(a), groups.get(b)}
    members = [names[source_id] for source_id, label in groups.items() if label in joined]
    if len(members) <= len((a, b)):
        return ""
    return ", ".join(sorted(members, key=str.casefold))


def _render_sources(
    request: Request,
    conn: sqlite3.Connection,
    context: dict[str, Any],
    *,
    status_code: int = 200,
) -> Response:
    """The Sources page, with the Catalog in use shown in its Catalog card."""
    sources = list_sources(conn)
    pairs = _pair_rows(conn, sources)
    rows = _source_row_context(conn, sources)
    states = rows["source_states"]
    disabled = [source for source in sources if not source.enabled]
    # A key form that failed on a disabled Source must not end up inside a closed fold.
    failed_key = context.get("key_error", {}).get("source_id")
    page = {
        "sources": sources,
        # Sources that need a look come first; the sort keeps the rest in their usual order.
        "enabled_sources": sorted(
            (source for source in sources if source.enabled),
            key=lambda source: _PROBLEMS_FIRST.get(states[source.id], len(_PROBLEMS_FIRST)),
        ),
        "disabled_sources": disabled,
        "open_disabled": len(disabled) == len(sources)
        or any(source.id == failed_key for source in disabled),
        "catalog": active_catalog(web_services(request).data_dir),
        "next_fetches": _next_fetches(request),
        "pair_questions": [row for row in pairs if row.answer is None],
        "compared_pairs": [row for row in pairs if row.answer is not None],
        **rows,
    }
    page.update(context)
    return render(request, "sources.html", page, status_code=status_code)


def _set_enabled(conn: sqlite3.Connection, source_id: str, enabled: bool) -> Source:
    """``store.sources.set_enabled``, which refuses a dropped Source or one waiting for its key."""
    return store_set_enabled(conn, source_id, enabled)


def _apply_enabled_change(
    request: Request,
    conn: sqlite3.Connection,
    source_id: str,
    enabled: bool,
) -> Response:
    """Shared body of the enable/disable handlers below.

    Without htmx: ``NotFoundError`` re-renders the full Sources page with the
    message (404), and so does a Source the Catalog dropped (409, see :func:`_dropped`);
    success is the usual ``303`` to ``/sources``.

    With htmx (``HX-Request``) the answer is always the Source's row, status
    ``200``: htmx swaps only 2xx bodies by default, and a full page can't go
    inside a ``<tr>``. An unknown or dropped Source gets a one-cell error row.
    """
    htmx = request.headers.get("HX-Request") == "true"
    try:
        source = _set_enabled(conn, source_id, enabled)
    except (NotFoundError, PolicyError) as exc:
        if htmx:
            return render_fragment(
                request, "_source_row_missing.html", {"source_id": source_id, "error": str(exc)}
            )
        return _render_sources(
            request,
            conn,
            {"error": str(exc)},
            status_code=404 if isinstance(exc, NotFoundError) else 409,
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


def _pair_answer(value: str) -> PairAnswer:
    if value == "one":
        return "one"
    if value == "separate":
        return "separate"
    raise ValueError("choose Count as one or Keep separate")


@router.post("/sources/pairs", dependencies=[Depends(check_csrf)])
def answer_pair_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    *,
    a: Annotated[str, Form()] = "",
    b: Annotated[str, Form()] = "",
    answer: Annotated[str, Form()] = "",
) -> Response:
    """Save whether two lists count as one, from a question or an earlier answer."""
    try:
        answer_pair(conn, a, b, _pair_answer(answer))
    except NotFoundError as exc:
        return _render_sources(request, conn, {"error": str(exc)}, status_code=404)
    except ValueError as exc:
        error = f"Could not save the answer: {exc}."
        return _render_sources(request, conn, {"error": error}, status_code=400)
    flash(request, "Saved. It applies from the next Compile.")
    return RedirectResponse("/sources", status_code=303)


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


# The add form's labels, for errors about a field.
_CUSTOM_LABELS = {
    "id": "Id",
    "name": "Name",
    "url": "URL",
    "role": "Use as",
    "format": "Format",
    "kind": "Contains",
    "category": "Category",
    "csv_column": "CSV column",
    "json_keys": "JSON keys",
}


def _sentence(message: str) -> str:
    """``message`` as a sentence: a capital first letter (unless it starts with a URL
    scheme or a name) and a full stop."""
    first = message.split(" ", 1)[0]
    if first.isalpha() and first.islower():
        message = message[0].upper() + message[1:]
    return message if message.endswith(".") else f"{message}."


def _custom_problem(exc: ValidationError) -> str:
    """Each field error as ``Label: message``, without pydantic's ``Value error,`` prefix."""
    problems = []
    for err in exc.errors():
        field = str(err["loc"][0]) if err["loc"] else ""
        message = str(err["msg"]).removeprefix("Value error, ")
        label = _CUSTOM_LABELS.get(field, field)
        problems.append(f"{label}: {message}" if label else message)
    return _sentence("; ".join(problems))


def _custom_error(
    request: Request, conn: sqlite3.Connection, message: str, form: dict[str, Any]
) -> Response:
    """The page again with the add form open, its error and what was typed (never the key)."""
    return _render_sources(
        request, conn, {"custom_error": message, "custom_form": form}, status_code=400
    )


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
    form = {
        "name": name,
        "url": url,
        "kind": kind,
        "id": id,
        "role": role,
        "format": format,
        "category": category,
        "csv_column": csv_column,
        "json_keys": json_keys,
        "key_send_as": key_send_as,
        "key_name": key_name,
        # The Advanced section holds these: open it when one was filled in.
        "advanced": bool(
            id.strip()
            or format != "plain"
            or csv_column
            or json_keys.strip()
            or key_name.strip()
            or key_secret.strip()
        ),
    }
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
        return _custom_error(request, conn, _custom_problem(exc), form)
    refusal = web_file_url_error(payload.url, web_services(request).data_dir)
    if refusal is not None:
        return _custom_error(request, conn, _sentence(refusal), form)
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
        return _custom_error(request, conn, _sentence(str(exc)), form)
    web_services(request).notify_sources_changed()
    list_name = "an Allowlist" if payload.role == "allowlist" else "a blocklist"
    warning = (
        f" Warning: {PLAIN_HTTP_WARNING}."
        if source_key is not None and sent_unencrypted(payload.url)
        else ""
    )
    flash(
        request,
        f"Added {payload.name} as {list_name} Source. "
        f"ThreatCull fetches it at the next scheduled run, or use Run now on the Runs page."
        f"{warning}",
    )
    return RedirectResponse("/sources", status_code=303)


def _key_error(
    request: Request,
    conn: sqlite3.Connection,
    source_id: str,
    message: str,
    *,
    send_as: str = "",
    name: str = "",
) -> Response:
    """The page again with the error in the Source's own key form, kept open with what
    was typed (never the key)."""
    key_error = {"source_id": source_id, "message": message, "send_as": send_as, "name": name}
    return _render_sources(request, conn, {"key_error": key_error}, status_code=400)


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
        source = get_source(conn, source_id)
    except NotFoundError as exc:
        return _render_sources(request, conn, {"error": str(exc)}, status_code=404)
    except PolicyError as exc:  # a Source whose row has no key form
        return _render_sources(
            request, conn, {"error": f"Key not saved for {source_id}: {exc}"}, status_code=400
        )
    except ValueError as exc:
        return _key_error(
            request, conn, source_id, f"Key not saved: {exc}", send_as=send_as, name=name
        )
    next_step = (
        "The next Fetch sends it."
        if source.enabled
        else "The Source is still disabled: click Enable to fetch it."
    )
    warning = f" Warning: {PLAIN_HTTP_WARNING}." if sent_unencrypted(source.url) else ""
    flash(request, f"Saved the key for {source_id}. {next_step}{warning}")
    return RedirectResponse(_row_link(source_id), status_code=303)


@router.post("/sources/{source_id}/key/remove", dependencies=[Depends(check_csrf)])
def remove_source_key_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    source_id: str,
    confirm: Annotated[str, Form()] = "",
) -> Response:
    """Remove a custom Source's key, once the confirm box is ticked: the page never
    shows the key, so it cannot be copied back."""
    if confirm != "true":
        return _key_error(request, conn, source_id, "Tick the confirm box to remove the key.")
    if not remove_source_key(conn, source_id):
        return _render_sources(
            request, conn, {"error": f"{source_id} has no key to remove"}, status_code=404
        )
    still = (
        " It stays enabled, so the next Fetch goes out without a key."
        if get_source(conn, source_id).enabled
        else ""
    )
    flash(request, f"Removed the key of {source_id}.{still}")
    return RedirectResponse(_row_link(source_id), status_code=303)
