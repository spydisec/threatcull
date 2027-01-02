# SPDX-License-Identifier: AGPL-3.0-only
"""The Lookup page: what ThreatCull knows about one Indicator."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from threatcull.clock import utcnow
from threatcull.datadir import outputs_dir
from threatcull.indicators import not_an_indicator
from threatcull.lookup import LOOKUP_MAX_LENGTH, LookupResult, lookup, output_labels
from threatcull.outputs.files import holds, output_path
from threatcull.store.outputs import list_outputs
from threatcull.store.runs import last_run
from threatcull.web.deps import get_conn, require_user
from threatcull.web.services import web_services
from threatcull.web.templating import render

router = APIRouter()


@router.get("/lookup")
def lookup_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    q: str = "",
) -> Response:
    context: dict[str, Any] = {"q": q, "result": None, "invalid": None}
    value = q.strip()
    if len(q) > LOOKUP_MAX_LENGTH:
        context["invalid"] = f"That value is too long (over {LOOKUP_MAX_LENGTH} characters)."
    elif q and not value:
        context["invalid"] = "Enter an IP, CIDR or domain."
    elif value:
        result = lookup(conn, value, now=utcnow())
        if result is None:
            context["invalid"] = f"{not_an_indicator(value)}."
        else:
            context["result"] = result
            context.update(_published(conn, outputs_dir(web_services(request).data_dir), result))
    return render(request, "lookup.html", context)


def _published(conn: sqlite3.Connection, out_dir: Path, result: LookupResult) -> dict[str, Any]:
    """Which Outputs hold the Indicator now, and what the next Compile changes.

    ``published`` comes from the files devices download. ``result`` says which Outputs
    qualify it, which differs after a cap, a blocked Compile or a change since.
    """
    outputs = list_outputs(conn)
    eligible = set(result.eligible_outputs)
    published = {o.name for o in outputs if holds(output_path(out_dir, o), o, result.value)}
    missing = [o for o in outputs if o.name in eligible - published]
    last_compile = last_run(conn, "compile")
    groups = {
        "published": [o.name for o in outputs if o.name in published],
        "joining": [o.name for o in missing if not o.max_entries],
        "capped": [o.name for o in missing if o.max_entries],
        "leaving": [o.name for o in outputs if o.name in published - eligible],
    }
    return {
        **{key: output_labels(conn, tuple(names)) for key, names in groups.items()},
        "blocked": last_compile is not None and last_compile.status == "blocked",
    }
