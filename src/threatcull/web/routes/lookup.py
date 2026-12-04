# SPDX-License-Identifier: AGPL-3.0-only
"""The Lookup page: what ThreatCull knows about one Indicator."""

from __future__ import annotations

import sqlite3
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from starlette.responses import Response

from threatcull.clock import utcnow
from threatcull.indicators import not_an_indicator
from threatcull.lookup import LOOKUP_MAX_LENGTH, lookup, output_labels
from threatcull.web.deps import get_conn, require_user
from threatcull.web.templating import render

router = APIRouter()


@router.get("/lookup")
def lookup_page(
    request: Request,
    conn: Annotated[sqlite3.Connection, Depends(get_conn)],
    user: Annotated[str, Depends(require_user)],
    q: str = "",
) -> Response:
    context: dict[str, Any] = {"q": q, "result": None, "labels": (), "invalid": None}
    if len(q) > LOOKUP_MAX_LENGTH:
        context["invalid"] = f"That value is too long (over {LOOKUP_MAX_LENGTH} characters)."
    elif q:
        result = lookup(conn, q, now=utcnow())
        if result is None:
            context["invalid"] = f"{not_an_indicator(q)}."
        else:
            context["result"] = result
            context["labels"] = output_labels(conn, result.eligible_outputs)
    return render(request, "lookup.html", context)
