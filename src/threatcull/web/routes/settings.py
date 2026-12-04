# SPDX-License-Identifier: AGPL-3.0-only
"""The Settings page: API tokens and the configuration export and import."""

from __future__ import annotations

import logging
import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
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
from threatcull.store.errors import NotFoundError, NotOwnerError
from threatcull.store.runs import compile_history
from threatcull.store.settings import load_settings
from threatcull.store.sources import web_file_url_error
from threatcull.web.deps import check_csrf, get_conn, require_user
from threatcull.web.routes._pages_common import read_upload
from threatcull.web.services import web_services
from threatcull.web.session import flash
from threatcull.web.templating import render

router = APIRouter()
log = logging.getLogger(__name__)

API_TOKEN_REVOKED = "API token revoked."  # noqa: S105 - a flash message, not a secret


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
    return {
        "settings": load_settings(conn),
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
        context = _settings_context(request, conn, api_token_error=str(exc))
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
    except NotFoundError as exc:
        context = _settings_context(request, conn, api_token_error=str(exc))
        return render(request, "settings.html", context, status_code=404)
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
    flash(request, API_TOKEN_REVOKED)
    # No "#api-tokens" fragment: the confirmation shows at the top of the page.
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
    return render(request, "settings.html", context)
