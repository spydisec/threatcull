# SPDX-License-Identifier: AGPL-3.0-only
"""The Settings page: Pipeline settings, API tokens, configuration export and import."""

from __future__ import annotations

import logging
import re
import sqlite3
from collections.abc import Mapping
from dataclasses import replace
from decimal import Decimal
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from pydantic import BaseModel
from starlette.responses import RedirectResponse, Response

from threatcull.clock import utcnow
from threatcull.datadir import outputs_dir, storage_bytes
from threatcull.store.api_tokens import create_api_token, list_api_tokens, revoke_api_token
from threatcull.store.config import (
    FEEDS_EMPTY_NOTE,
    MAX_CONFIG_BYTES,
    apply_config,
    dump_config,
    parse_config,
)
from threatcull.store.db import transaction
from threatcull.store.errors import AlreadyExistsError, NotFoundError, NotOwnerError
from threatcull.store.runs import compile_history
from threatcull.store.settings import INT_BOUNDS, Settings, load_settings, save_settings
from threatcull.store.sources import web_file_url_error
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.routes._pages_common import read_upload
from threatcull.web.services import web_services
from threatcull.web.session import flash
from threatcull.web.templating import render

router = APIRouter()
log = logging.getLogger(__name__)

API_TOKEN_REVOKED = "API token {name} revoked."  # noqa: S105 - a flash message, not a secret
API_TOKEN_GONE = "API token {name} does not exist. It may have been revoked already."  # noqa: S105
_TOKEN_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")  # the store's name pattern
DUPLICATE_NAME_HINT = (
    " Its value was shown once, when it was created. If you did not copy it, revoke it and "
    "create a new one."
)


# The forms post to these addresses. A refresh after the redirect, or the address typed in
# the bar, sends a GET: it goes back to the page instead of a "Method Not Allowed".
@router.get("/settings/api-tokens")
@router.get("/settings/api-tokens/revoke")
@router.get("/settings/pipeline")
@router.get("/settings/import")
def settings_form_address(user: Annotated[str, Depends(require_user)]) -> Response:
    return RedirectResponse("/settings", status_code=303)


@router.get("/settings")
def settings_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    return render(request, "settings.html", _settings_context(request, conn))


def _settings_context(request: Request, conn: sqlite3.Connection, **extra: Any) -> dict[str, Any]:
    database, outputs = storage_bytes(web_services(request).data_dir)
    # The number the last Compile recorded. Counting the table here took seconds on a
    # database with millions of Sightings, on every load of the page.
    newest = compile_history(conn, limit=1)
    stats = newest[-1].compile_stats if newest else None
    settings = load_settings(conn)
    form_values = pipeline_form_values(settings)
    return {
        "settings": settings,
        "pipeline_form": form_values,
        "pipeline_orig": form_values,
        "int_bounds": INT_BOUNDS,
        "percent_bounds": PERCENT_BOUNDS,
        "database_bytes": database,
        "outputs_bytes": outputs,
        "sighting_count": stats.sightings if stats else None,
        "api_tokens": list_api_tokens(conn),
        **extra,
    }


# API tokens are managed here and in the CLI only. These are page routes: they need a
# session and the CSRF token, and page routes ignore ``Authorization: Bearer``, so an
# API token can't create or revoke tokens.
@router.post("/settings/api-tokens", dependencies=[Depends(check_csrf)])
def create_api_token_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    # Defaulted to "" so an empty name reaches the store's own validation message.
    name: Annotated[str, Form()] = "",
) -> Response:
    name = name.strip()
    try:
        token = create_api_token(conn, name, user, now=utcnow())
    except (ValueError, NotFoundError) as exc:
        # A refresh of the page that showed a new token posts the same name again.
        message = (
            f"{exc}." + DUPLICATE_NAME_HINT if isinstance(exc, AlreadyExistsError) else str(exc)
        )
        context = _settings_context(request, conn, api_token_error=message, api_token_name=name)
        return render(request, "settings.html", context, status_code=400)
    # Logs the token's name, never its value: semgrep's credential-leak rule matches on
    # the word "token" in the message.
    log.info("API token %s created for user %s by %s", name, user, user)  # nosemgrep
    context = _settings_context(request, conn, revealed_api_token=token, revealed_api_name=name)
    return render(request, "settings.html", context, headers={"Cache-Control": "no-store"})


# The name travels as a form field, not in the path: a token named "." or ".." would
# otherwise give a URL the browser rewrites before it sends it.
@router.post("/settings/api-tokens/revoke", dependencies=[Depends(check_csrf)])
def revoke_api_token_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    name: Annotated[str, Form()] = "",
    # A string, so a hand-made value such as "maybe" gets the message below instead of
    # FastAPI's JSON 422.
    confirm: Annotated[str, Form()] = "",
) -> Response:
    if confirm != "true":
        message = "Tick the confirm box to revoke an API token."
        context = _settings_context(request, conn, api_token_error=message)
        return render(request, "settings.html", context, status_code=400)
    try:
        revoke_api_token(conn, name, owner=user)
    except NotFoundError:
        # Gone already, as the user wanted: say so at the top of the page, not as a failure.
        # The name came from the form: only a valid one goes into the session cookie.
        shown = name if _TOKEN_NAME.fullmatch(name) else "with that name"
        flash(request, API_TOKEN_GONE.format(name=shown))
        return RedirectResponse("/settings", status_code=303)
    except NotOwnerError as exc:
        # Every user sees every token, but only its owner revokes it here. The command
        # line stays the way to revoke a token for someone else.
        message = (
            f"API token {name} belongs to {exc.owner}, and only {exc.owner} can revoke it "
            f"here. To revoke it for them, run threatcull api-token revoke {name} on the "
            "command line."
        )
        context = _settings_context(request, conn, api_token_error=message)
        return render(request, "settings.html", context, status_code=403)
    # A name that existed passed the store's name pattern, so it is safe to log; the
    # value is never logged.
    log.info("API token %s of user %s revoked by %s", name, user, user)  # nosemgrep
    flash(request, API_TOKEN_REVOKED.format(name=name))
    # No "#api-tokens" fragment: the confirmation shows at the top of the page.
    return RedirectResponse("/settings", status_code=303)


PIPELINE_SAVED = "Pipeline settings saved. The next Compile uses them."
PIPELINE_UNCHANGED = "Nothing to save: no Pipeline setting was changed."

# The form's fields: each whole-number setting, then the two ratios as percentages.
PIPELINE_INTS: Final = tuple(INT_BOUNDS)
PIPELINE_PERCENTS: Final = ("max_shrink", "max_stale_ratio")
PERCENT_BOUNDS: Final = (1, 99)

# How the form names each field, for the error messages.
PIPELINE_LABELS: Final[Mapping[str, str]] = {
    "active_window_days": "Active window",
    "retention_days": "Retention",
    "stale_after_hours": "Stale after",
    "frozen_after_days": "Frozen after",
    "tier_high": "High tier",
    "tier_medium": "Medium tier",
    "max_shrink": "Shrink limit",
    "max_stale_ratio": "Stale limit",
}
PIPELINE_UNITS: Final[Mapping[str, str]] = {
    "active_window_days": " days",
    "retention_days": " days",
    "stale_after_hours": " hours",
    "frozen_after_days": " days",
    "tier_high": " Sources",
    "tier_medium": " Sources",
    "max_shrink": " percent",
    "max_stale_ratio": " percent",
}
_OUT_OF_RANGE = re.compile(r"setting (\w+) must be (\d+) to (\d+)")
# A number as a type=number field sends it: the browser lets "31.0" or "3.1e1" through
# a step=1 field, so those count as the whole number they are.
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]{1,3})?")
_MAX_WHOLE = 999_999_999


class PipelineFieldError(ValueError):
    """A Pipeline value the form refuses, with the fields it is about."""

    def __init__(self, message: str, *fields: str) -> None:
        super().__init__(message)
        self.fields = fields


def _whole_number(value: str) -> int | None:
    """``value`` as a whole number, or ``None`` when it is not one."""
    # ASCII digits only: int() would also take "1_0", "+5" or non-ASCII digits.
    if not _NUMBER.fullmatch(value):
        return None
    number = Decimal(value)
    if number != number.to_integral_value() or number > _MAX_WHOLE:
        return None
    return int(number)


class PipelineFormIn(BaseModel):
    """The Pipeline form: each value as entered, and the value the page showed.

    Strings defaulted to "", so a missing or hand-made value gets a message on the page
    instead of FastAPI's JSON 422. The ``orig_`` fields let the route apply only the
    values the user changed.
    """

    active_window_days: str = ""
    retention_days: str = ""
    stale_after_hours: str = ""
    tier_high: str = ""
    tier_medium: str = ""
    frozen_after_days: str = ""
    max_shrink: str = ""
    max_stale_ratio: str = ""
    orig_active_window_days: str = ""
    orig_retention_days: str = ""
    orig_stale_after_hours: str = ""
    orig_tier_high: str = ""
    orig_tier_medium: str = ""
    orig_frozen_after_days: str = ""
    orig_max_shrink: str = ""
    orig_max_stale_ratio: str = ""

    def entered(self) -> dict[str, str]:
        """The values in the form when the user saved it."""
        return {name: getattr(self, name) for name in (*PIPELINE_INTS, *PIPELINE_PERCENTS)}

    def shown(self) -> dict[str, str]:
        """The values the page showed when it loaded."""
        return {name: getattr(self, f"orig_{name}") for name in self.entered()}


def pipeline_form_values(settings: Settings) -> dict[str, str]:
    """The form's values for ``settings``: the ratios as whole percentages."""
    values = {name: str(getattr(settings, name)) for name in PIPELINE_INTS}
    low, high = PERCENT_BOUNDS
    for name in PIPELINE_PERCENTS:
        # Rounded half up, kept inside the form's range: an imported 0.004 shows as 1. The
        # route leaves the stored value alone unless the user changes the field.
        percent = int(getattr(settings, name) * 100 + 0.5)
        values[name] = str(min(max(percent, low), high))
    return values


def _plain_settings_error(message: str) -> PipelineFieldError:
    """Say a ``Settings`` ValueError in the form's own words."""
    if match := _OUT_OF_RANGE.fullmatch(message):
        name, low, high = match.groups()
        label = PIPELINE_LABELS.get(name, name)
        units = PIPELINE_UNITS.get(name, "")
        return PipelineFieldError(f"{label} must be {low} to {high}{units}.", name)
    if message.startswith("setting tiers"):
        return PipelineFieldError(
            "The Medium tier must be lower than the High tier.", "tier_medium", "tier_high"
        )
    if message.startswith("setting retention_days"):
        return PipelineFieldError(
            "Retention must be at least as long as the Active window.",
            "retention_days",
            "active_window_days",
        )
    if message.startswith("setting ratios"):
        low, high = PERCENT_BOUNDS
        return PipelineFieldError(
            f"The Shrink limit and the Stale limit must be {low} to {high} percent.",
            "max_shrink",
            "max_stale_ratio",
        )
    return PipelineFieldError(message)


def _changed_values(entered: Mapping[str, str], shown: Mapping[str, str]) -> dict[str, Any]:
    """The fields the user changed, as ``Settings`` values; raises ``ValueError``.

    A field whose value still matches what the page showed is left out, so saving never
    rewrites a value the user didn't touch: a ratio imported as 0.333 stays 0.333, and
    a change someone else saved after this page loaded stays.
    """
    changed: dict[str, Any] = {}
    for name, raw in entered.items():
        value = raw.strip()
        if value == shown[name].strip():
            continue
        number = _whole_number(value)
        if number is None:
            raise PipelineFieldError(f"{PIPELINE_LABELS[name]} must be a whole number.", name)
        # Settings checks the range: a percentage of 0 or 100 makes a ratio it refuses.
        changed[name] = number / 100 if name in PIPELINE_PERCENTS else number
    return changed


# Any logged-in user may change these, as any logged-in user may import a configuration
# that changes them. Saving starts no Compile: the next one reads the new values.
@router.post("/settings/pipeline", dependencies=[Depends(check_csrf)])
def save_pipeline_settings(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    form: Annotated[PipelineFormIn, Form()],
) -> Response:
    entered, shown = form.entered(), form.shown()
    try:
        changed = _changed_values(entered, shown)
        if changed:
            # As the configuration import does: the changed values go onto what is
            # stored now, read and written in one transaction.
            with transaction(conn):
                try:
                    merged = replace(load_settings(conn), **changed)
                except ValueError as exc:
                    raise _plain_settings_error(str(exc)) from exc
                save_settings(conn, merged)
    except ValueError as exc:
        context = _settings_context(
            request,
            conn,
            pipeline_error=str(exc),
            pipeline_error_fields=getattr(exc, "fields", ()),
            pipeline_form=entered,
            pipeline_orig=shown,
        )
        return render(request, "settings.html", context, status_code=400)
    if not changed:
        flash(request, PIPELINE_UNCHANGED)
        return RedirectResponse("/settings", status_code=303)
    log.info("Pipeline settings %s changed by %s", ", ".join(sorted(changed)), user)
    flash(request, PIPELINE_SAVED)
    return RedirectResponse("/settings", status_code=303)


@router.get("/settings/export")
def export_settings(
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
) -> Response:
    now = utcnow()
    filename = f"threatcull-config-{now:%Y-%m-%d}.yaml"
    return Response(
        dump_config(conn, now=now),
        media_type="application/yaml",
        headers={"content-disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/settings/import", dependencies=[Depends(check_csrf)])
def import_settings(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    file: Annotated[UploadFile | None, File()] = None,
    restore_tokens: Annotated[bool, Form()] = False,
) -> Response:
    data_dir = web_services(request).data_dir
    try:
        result = apply_config(
            conn,
            parse_config(read_upload(file, MAX_CONFIG_BYTES)),
            now=utcnow(),
            url_check=lambda url: web_file_url_error(url, data_dir),
            restore_tokens=restore_tokens,
            outputs_dir=outputs_dir(data_dir),
        )
    except ValueError as exc:  # ConfigError, or no file chosen
        context = _settings_context(request, conn, import_error=str(exc))
        return render(request, "settings.html", context, status_code=400)
    web_services(request).notify_sources_changed()
    context = _settings_context(
        request,
        conn,
        import_result=result,
        feeds_empty_note=FEEDS_EMPTY_NOTE if restore_tokens else "",
    )
    # New Feed Tokens show once, in this page: as with an API token, keep it out of caches.
    headers = {"Cache-Control": "no-store"} if result.new_feed_tokens else None
    return render(request, "settings.html", context, headers=headers)
