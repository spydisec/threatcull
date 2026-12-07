# SPDX-License-Identifier: AGPL-3.0-only
"""Download a feed once and count what ThreatCull would keep from it.

Used by the maintainer scripts: the Catalog request bot (``scripts/catalog_request.py``)
and the Catalog health check (``scripts/catalog_health.py``).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Literal

from threatcull.catalog import CatalogEntry
from threatcull.fetcher import Fetcher, FetchError
from threatcull.fetching import scan
from threatcull.parsers import ParseError
from threatcull.source_key import SourceKey, redact
from threatcull.store.sources import ParseDefinition

ProblemKind = Literal["download", "parse", "html", "empty"]

# What probe_feed needs: enough to download and parse a list.
Feed = ParseDefinition


@dataclass(frozen=True)
class FeedProbe:
    valid: int
    rejected: int
    error: str | None  # the download failed
    html: bool = False
    # SHA-256 of the sorted, de-duplicated valid entries: comment headers, order and
    # duplicates do not change it, so it only moves when the list itself changes.
    set_sha256: str = ""
    parse_error: str | None = None  # downloaded, but not valid JSON or CSV

    @property
    def problem(self) -> tuple[ProblemKind, str] | None:
        """Why this feed is unusable, as (kind, short detail), or None when it is usable.

        The one place that decides: the request bot words each kind for submitters,
        the health check counts any of them as a failed run.
        """
        if self.error:
            return ("download", self.error)
        if self.parse_error:
            return ("parse", self.parse_error)
        if self.html:
            return ("html", "HTML page, not a list")
        if self.valid == 0:
            return ("empty", f"0 valid entries ({self.rejected} lines rejected)")
        return None


def probe_feed(
    entry: Feed | CatalogEntry, fetch: Fetcher, *, key: SourceKey | None = None
) -> FeedProbe:
    """Download the feed once and count what ThreatCull would keep from it.

    ``key`` is the feed's key, if it needs one; it is sent the way a Fetch sends it
    and never appears in the probe's error.
    """
    try:
        result = fetch(entry.url, etag=None, last_modified=None, key=key)
    except FetchError as exc:
        return FeedProbe(0, 0, redact(str(exc), key))
    if isinstance(entry, CatalogEntry):
        entry = ParseDefinition.of(entry)
    try:
        listed = scan(result, entry)
        if listed.html:
            return FeedProbe(0, 0, None, html=True)
        kept: set[str] = set()
        valid = 0
        for indicator in listed:
            valid += 1  # every valid line, duplicates included, as before
            kept.add(indicator.value)
    except ParseError as exc:
        return FeedProbe(0, 0, None, parse_error=str(exc))
    finally:
        result.close()
    digest = hashlib.sha256("\n".join(sorted(kept)).encode()).hexdigest() if kept else ""
    return FeedProbe(valid, listed.invalid, None, set_sha256=digest)
