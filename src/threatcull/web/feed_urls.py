# SPDX-License-Identifier: AGPL-3.0-only
"""The shape of a feed URL, the address a device fetches an Output from.

A Feed Token rides in one of two places, and the routes, the API, the pages and the
access-log redaction all build on these definitions:

    /o/<name>?token=<token>   (query string)
    /o/<name>/<token>         (path segment)
"""

from __future__ import annotations

from typing import Literal

FEED_PREFIX = "/o"
QUERY_TOKEN_ROUTE = FEED_PREFIX + "/{name}"
PATH_TOKEN_ROUTE = FEED_PREFIX + "/{name}/{token}"

TokenStyle = Literal["query", "path"]


def feed_url(base: str, name: str, token: str | None = None, style: TokenStyle = "query") -> str:
    """The feed URL of Output ``name`` under ``base`` (``""`` for a bare path).

    Without ``token`` the result is the URL with no Feed Token. ``style`` puts the token in
    the query string or in a path segment. A trailing slash on ``base`` is dropped, so
    ``request.base_url`` works as it is.
    """
    url = f"{base.rstrip('/')}{FEED_PREFIX}/{name}"
    if token is None:
        return url
    return f"{url}/{token}" if style == "path" else f"{url}?token={token}"
