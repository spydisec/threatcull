# SPDX-License-Identifier: AGPL-3.0-only
"""The Outputs page: list Outputs, create one, rotate a Feed Token, change a minimum."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, Request
from pydantic import ValidationError
from starlette.responses import RedirectResponse, Response

from threatcull.clock import utcnow
from threatcull.health import stale_source_ids
from threatcull.outputs.formats import FORMATS
from threatcull.policy.groups import counting_lists
from threatcull.policy.scoring import output_floor
from threatcull.store.db import transaction
from threatcull.store.errors import AlreadyExistsError, NotFoundError
from threatcull.store.outputs import (
    MAX_MIN_LISTS,
    NAME_PATTERN,
    OutputSpec,
    create_output,
    get_output,
    list_outputs,
    rotate_token,
    set_max_entries,
    set_min_lists,
)
from threatcull.store.settings import load_settings
from threatcull.store.source_pairs import load_groups
from threatcull.store.sources import list_sources
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.schemas import OutputCreateIn
from threatcull.web.session import flash
from threatcull.web.templating import render

router = APIRouter()


def _outputs_context(request: Request, conn: sqlite3.Connection) -> dict[str, Any]:
    # One snapshot: the notices need every Source to match its group.
    with transaction(conn, begin="DEFERRED"):
        outputs = list_outputs(conn)
        unreachable = _unreachable(conn, outputs)
    return {
        "outputs": outputs,
        "unreachable": unreachable,
        "base_url": str(request.base_url),
        "domain_only_formats": {name for name, spec in FORMATS.items() if spec.domain_only},
    }


def _unreachable(conn: sqlite3.Connection, outputs: Sequence[OutputSpec]) -> dict[str, str]:
    """A notice for each Output that needs a higher score than any Indicator can have now."""
    settings = load_settings(conn)
    sources = list_sources(conn)
    groups = load_groups(conn)
    stale = stale_source_ids(sources, now=utcnow(), settings=settings)
    notices: dict[str, str] = {}
    for output in outputs:
        needed = output_floor(output, settings)
        counting = counting_lists(output.kind, sources, groups, stale)
        if counting < needed:
            notices[output.name] = (
                f"Needs {needed} list{'' if needed == 1 else 's'}; "
                f"you have {counting} that count, so the next Compile leaves this Output empty."
            )
    return notices


_MIN_LISTS_ERROR = (
    f"At least N lists must be a whole number from 1 to {MAX_MIN_LISTS}. "
    "Leave it empty for no minimum."
)

_MAX_ENTRIES_ERROR = (
    "Max entries must be a whole number, 1 or more, with at most 18 digits. "
    "Leave it empty for no cap."
)

# The create form's message for a field OutputCreateIn refuses, in the form's own words.
_CREATE_FIELD_ERRORS = {
    "name": "Enter a name.",
    "kind": "Pick a kind from the list.",
    "categories": "Tick at least one category.",
    "min_tier": "Pick a min tier from the list.",
    "max_entries": (
        "Max entries must be 1 or more, with at most 18 digits. Leave it empty for no cap."
    ),
    "min_lists": _MIN_LISTS_ERROR,
    "format": "Pick a format from the list.",
}


@router.get("/outputs")
def outputs_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    create: bool = False,
) -> Response:
    """``?create=1`` opens the "Create an Output" form."""
    context = _outputs_context(request, conn) | {"open_create": create}
    return render(request, "outputs.html", context)


@router.post("/outputs/{name}/rotate", dependencies=[Depends(check_csrf)])
def rotate_output_token_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    name: str,
    confirm: Annotated[bool, Form()] = False,
) -> Response:
    if not confirm:
        context = _outputs_context(request, conn)
        context["error"] = (
            f"Tick Confirm to rotate the token for {name}: its current feed URL stops working."
        )
        context["rotate_error_name"] = name
        return render(request, "outputs.html", context, status_code=400)
    try:
        token = rotate_token(conn, name)
    except NotFoundError as exc:
        context = _outputs_context(request, conn)
        context["error"] = str(exc)
        return render(request, "outputs.html", context, status_code=404)
    context = _outputs_context(request, conn)
    context.update({"revealed_name": name, "revealed_token": token, "revealed_rotated": True})
    return render(request, "outputs.html", context, headers={"Cache-Control": "no-store"})


@router.post("/outputs/{name}/min-lists", dependencies=[Depends(check_csrf)])
def set_output_min_lists_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    name: str,
    min_lists: Annotated[str, Form()] = "",
) -> Response:
    try:
        get_output(conn, name)
        set_min_lists(conn, name, _optional_int(min_lists))
    except NotFoundError as exc:
        context = _outputs_context(request, conn)
        context["error"] = str(exc)
        return render(request, "outputs.html", context, status_code=404)
    except ValueError:
        context = _outputs_context(request, conn)
        context.update({"error": _MIN_LISTS_ERROR, "min_lists_error_name": name})
        return render(request, "outputs.html", context, status_code=400)
    flash(request, "Saved. It applies from the next Compile.")
    return RedirectResponse("/outputs", status_code=303)


@router.post("/outputs/{name}/max-entries", dependencies=[Depends(check_csrf)])
def set_output_max_entries_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    name: str,
    max_entries: Annotated[str, Form()] = "",
) -> Response:
    try:
        get_output(conn, name)
        set_max_entries(conn, name, _optional_int(max_entries))
    except NotFoundError as exc:
        context = _outputs_context(request, conn)
        context["error"] = str(exc)
        return render(request, "outputs.html", context, status_code=404)
    except ValueError:
        context = _outputs_context(request, conn)
        context.update({"error": _MAX_ENTRIES_ERROR, "max_entries_error_name": name})
        return render(request, "outputs.html", context, status_code=400)
    flash(request, "Saved. It applies from the next Compile.")
    return RedirectResponse("/outputs", status_code=303)


def _create_output_error(
    request: Request,
    conn: sqlite3.Connection,
    message: str,
    field: str,
    form: dict[str, Any],
) -> Response:
    """The page again with the create form open, filled in as submitted, and
    ``field`` marked as the one to fix."""
    context = _outputs_context(request, conn)
    context.update({"create_error": message, "create_error_field": field, "form": form})
    return render(request, "outputs.html", context, status_code=400)


def _optional_int(text: str) -> int | None:
    """A number typed into an optional form field, None if it was left empty.

    Raises ValueError for anything but a whole number.
    """
    text = text.strip()
    return int(text) if text else None


def _sentence(exc: Exception) -> str:
    """A store error as a sentence: capital first letter, full stop."""
    text = str(exc)
    return f"{text[:1].upper()}{text[1:]}."


@router.post("/outputs", dependencies=[Depends(check_csrf)])
def create_output_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    *,
    # Defaulted to "" (not required): an empty *required* Form field is
    # treated by FastAPI as missing (a 422 that would bypass our inline 400),
    # so these fall through to OutputCreateIn's own validation instead.
    name: Annotated[str, Form()] = "",
    kind: Annotated[str, Form()] = "",
    categories: Annotated[tuple[str, ...], Form()] = (),
    min_tier: Annotated[str, Form()] = "high",
    max_entries: Annotated[str, Form()] = "",
    min_lists: Annotated[str, Form()] = "",
    format: Annotated[str, Form()] = "plain",
) -> Response:
    form = {
        "name": name,
        "kind": kind,
        "categories": set(categories),
        "min_tier": min_tier,
        "max_entries": max_entries,
        "min_lists": min_lists,
        "format": format,
    }
    try:
        max_entries_value = _optional_int(max_entries)
    except ValueError:
        return _create_output_error(
            request, conn, "Max entries must be a whole number.", "max_entries", form
        )
    try:
        min_lists_value = _optional_int(min_lists)
    except ValueError:
        return _create_output_error(request, conn, _MIN_LISTS_ERROR, "min_lists", form)
    try:
        payload = OutputCreateIn(
            name=name,
            kind=kind,
            categories=categories,
            min_tier=min_tier,
            max_entries=max_entries_value,
            min_lists=min_lists_value,
            format=format,
        )
    except ValidationError as exc:
        field = str(exc.errors()[0]["loc"][0])
        return _create_output_error(request, conn, _CREATE_FIELD_ERRORS[field], field, form)
    try:
        spec = OutputSpec(
            payload.name,
            payload.kind,
            frozenset(payload.categories),
            payload.min_tier,
            payload.max_entries,
            payload.format,
            min_lists=payload.min_lists,
        )
    except ValueError as exc:
        # OutputCreateIn already checked every other field, so this is the
        # name pattern or a domain-only Format on an ip Output.
        field = "name" if not NAME_PATTERN.fullmatch(payload.name) else "format"
        return _create_output_error(request, conn, _sentence(exc), field, form)
    try:
        token = create_output(conn, spec)
    except AlreadyExistsError as exc:
        return _create_output_error(request, conn, _sentence(exc), "name", form)
    context = _outputs_context(request, conn)
    context.update(
        {"revealed_name": payload.name, "revealed_token": token, "revealed_rotated": False}
    )
    return render(request, "outputs.html", context, headers={"Cache-Control": "no-store"})
