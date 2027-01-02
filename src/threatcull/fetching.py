# SPDX-License-Identifier: AGPL-3.0-only
"""The Fetch pipeline: download → parse → normalise → stage → record Sightings.

Parsing, normalising and staging stream one candidate at a time, so a Source listing
millions of Indicators never needs a Python list or set of them.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from threatcull import __version__
from threatcull.fetcher import Fetcher, FetchError, FetchResult
from threatcull.indicators import Indicator, normalize
from threatcull.netguard import private_addresses_allowed
from threatcull.parsers import LINE_FORMATS, ParseError, SourceFormat, parse
from threatcull.source_key import SourceKey, redact
from threatcull.store.errors import PolicyError
from threatcull.store.runs import (
    FetchCounts,
    RecordedRun,
    fail_unfinished_runs,
    finish_run,
    recorded_run,
    start_run,
)
from threatcull.store.sightings import (
    apply_fetched,
    current_count,
    record_fetch_failure,
    record_not_modified,
    same_content,
    sightings_unchanged,
    stage_fetched,
)
from threatcull.store.source_keys import get_source_key
from threatcull.store.sources import ParseDefinition, Source, get_source, list_sources

_HTML_START = re.compile(r"[\s\ufeff]*<")
NOT_A_LIST = "looks like an HTML page, not a list"
# Collapse check: a Source with at least this many current Sightings that suddenly
# lists under COLLAPSE_RATIO of them is treated as a failed Fetch. It guards one
# Source's Sightings; the Shrink Guard (shrink_guard, ADR 0006) guards the Outputs.
COLLAPSE_MIN_CURRENT = 1000
COLLAPSE_RATIO = 0.1


@dataclass(frozen=True, slots=True)
class FetchOutcome:
    """What one Source's Fetch did; its Run row records the same.

    ``ok``: the download replaced the Source's Sightings, and the counts say how
    (``parsed``, ``valid`` and ``invalid`` lines, Sightings ``added`` and ``removed``).
    ``not_modified``: the list is the one already applied, so only the Sightings'
    last-seen time moved. ``failed``: the Source keeps its previous Sightings and
    ``error`` says why. The counts are zero unless the status is ``ok``.
    """

    source_id: str
    status: Literal["ok", "not_modified", "failed"]
    parsed: int = 0
    valid: int = 0
    invalid: int = 0
    added: int = 0
    removed: int = 0
    error: str | None = None


class Scan:
    """A download read as a list: its Indicators, one at a time, and the counts so far.

    ``html`` is True when the download is an HTML page (an error or login page)
    instead of a list; the Scan then yields nothing. Otherwise iterating parses
    and normalises the download lazily, so a list of millions of lines never sits
    in memory, and raises ParseError if the content cannot be parsed at all.
    ``parsed`` counts candidate lines and ``invalid`` the ones that are no valid
    Indicator; both are final once the iteration ends. Iterate a Scan once.
    """

    def __init__(self, result: FetchResult, definition: ParseDefinition) -> None:
        self._result = result
        self._definition = definition
        self.html = looks_like_html(definition.format, result)
        self.parsed = 0
        self.invalid = 0

    def __iter__(self) -> Iterator[Indicator]:
        if self.html:
            return
        definition = self._definition
        for raw in parse(
            definition.format,
            self._result.text_stream(),
            csv_column=definition.csv_column,
            json_keys=definition.json_keys,
        ):
            self.parsed += 1
            indicator = normalize(raw, definition.kind)
            if indicator is None:
                self.invalid += 1
            else:
                yield indicator


def scan(result: FetchResult, definition: ParseDefinition) -> Scan:
    """Read ``result`` as the list ``definition`` describes (see :class:`Scan`).

    The one place that decides what a download holds: the Fetch stages the Scan's
    Indicators and the feed probe (``feedcheck``) counts them.
    """
    return Scan(result, definition)


# The HTML check looks at this much of the download, past any leading whitespace.
_HEAD_BYTES = 4096


def content_digest(definition: ParseDefinition, result: FetchResult) -> str:
    """SHA-256 of a download plus everything that decides how it parses.

    The ThreatCull version is part of it, so an upgrade that changes parsing or
    validation reprocesses every list once instead of trusting the old result.
    """
    digest = hashlib.sha256()
    for part in (__version__, *definition.digest_parts(), result.sha256):
        digest.update(part.encode())
        digest.update(b"\0")
    return digest.hexdigest()


def fetch_source(
    conn: sqlite3.Connection, source: Source, fetcher: Fetcher, *, now: datetime
) -> FetchOutcome:
    """Fetch one Source: download, parse, and replace its Sightings when the list is usable.

    The contract callers rely on:

    - It never raises for a Source failure. A failed download, an unparseable or
      HTML reply, an empty or collapsed list, and any other ``Exception`` become a
      ``failed`` FetchOutcome; the Source keeps its previous Sightings and its
      ``last_error`` says why. Only BaseExceptions such as KeyboardInterrupt
      propagate.
    - It always records one Fetch Run for the Source, finished with the same
      status as the returned FetchOutcome.
    - It always closes the download, so a spooled temporary file never outlives it.
    - It sends the Source's key, if it has one, and no error it records holds the key.
    """
    with recorded_run(conn, "fetch", now=now, source_id=source.id) as run:
        return _fetch(conn, source, fetcher, run, now=now)


def _fetch(
    conn: sqlite3.Connection, source: Source, fetcher: Fetcher, run: RecordedRun, *, now: datetime
) -> FetchOutcome:
    """The body of fetch_source, inside its recorded Run."""
    timer = run.timer
    listed: Scan | None = None
    valid = 0
    result: FetchResult | None = None
    key: SourceKey | None = None
    try:
        key = get_source_key(conn, source.id, url=source.url)
        # A 304 only refreshes the Sightings already there: when some were pruned
        # meanwhile, ask for the whole list so they come back.
        trusted = sightings_unchanged(conn, source.id)
        # The operator typed a custom Source's URL, so it may name their own network.
        with timer.stage("download"), private_addresses_allowed(source.custom):
            result = fetcher(
                source.url,
                etag=source.etag if trusted else None,
                last_modified=source.last_modified if trusted else None,
                key=key,
            )
        if result.status == "not_modified":
            record_not_modified(conn, source.id, now=now)
            run.finish("not_modified")
            return FetchOutcome(source.id, "not_modified")
        digest = content_digest(source.parse_definition, result)
        if same_content(conn, source.id, digest):
            # Same bytes as the list already applied (a server without ETags, or
            # one that ignores them): skip parsing millions of lines again.
            record_not_modified(
                conn, source.id, now=now, validators=(result.etag, result.last_modified)
            )
            run.finish("not_modified")
            return FetchOutcome(source.id, "not_modified")
        listed = scan(result, source.parse_definition)
        error: str | None = NOT_A_LIST if listed.html else None
        if error is None:
            with timer.stage("parse"):  # parse, validate and stage, one line at a time
                valid = stage_fetched(conn, listed)
            error = _count_rejection(conn, source.id, valid, listed.parsed)
    except (FetchError, ParseError) as exc:
        error = str(exc)
    except Exception as exc:
        # One bad Source must not abort the whole Fetch (KeyboardInterrupt still does).
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if result is not None:
            result.close()  # a spooled download's temporary file goes now
    if error is not None:
        return _fail(conn, run, source.id, redact(error, key), now=now)
    # No error means the download arrived and was scanned.
    assert result is not None  # noqa: S101
    assert listed is not None  # noqa: S101
    try:
        with timer.stage("apply"):
            added, removed = apply_fetched(
                conn,
                source.id,
                now=now,
                etag=result.etag,
                last_modified=result.last_modified,
                content_sha256=digest,
            )
    except Exception as exc:
        return _fail(conn, run, source.id, redact(f"{type(exc).__name__}: {exc}", key), now=now)
    outcome = FetchOutcome(
        source.id,
        "ok",
        parsed=listed.parsed,
        valid=valid,
        invalid=listed.invalid,
        added=added,
        removed=removed,
    )
    counts = FetchCounts(
        parsed=outcome.parsed,
        valid=outcome.valid,
        invalid=outcome.invalid,
        added=added,
        removed=removed,
    )
    run.finish("ok", counts=counts)
    return outcome


def record_crashed_fetch(
    conn: sqlite3.Connection,
    source_id: str,
    error: str,
    *,
    now: datetime,
    after_run_id: int | None,
) -> None:
    """Record a Fetch of ``source_id`` that crashed around :func:`fetch_source`.

    fetch_source records every Source failure itself. This covers a crash outside
    it, such as a database error while reading the Source. ``after_run_id`` is the
    highest Run id before the Fetch began, or None when the crash came before it
    was read. A "running" Fetch Run of the Source above it is the one fetch_source
    started, so that Run is finished failed; with none, a failed Fetch Run is
    recorded. Older "running" Runs are left to the start-up sweep. The Source's
    ``last_error`` becomes ``error`` either way.
    """
    closed = 0
    if after_run_id is not None:
        closed = fail_unfinished_runs(
            conn, "fetch", source_id=source_id, started_after=after_run_id, now=now, error=error
        )
    if not closed:
        run_id = start_run(conn, "fetch", now=now, source_id=source_id)
        finish_run(conn, run_id, "failed", now=now, error=error)
    record_fetch_failure(conn, source_id, error, now=now)


def fetch_all(
    conn: sqlite3.Connection,
    fetcher: Fetcher,
    *,
    now: datetime,
    source_ids: Sequence[str] | None = None,
) -> list[FetchOutcome]:
    """Fetch every enabled Source, or only ``source_ids`` (which must be enabled)."""
    if source_ids:
        sources = [get_source(conn, source_id) for source_id in source_ids]
        disabled = [s.id for s in sources if not s.enabled]
        if disabled:
            raise PolicyError(f"Sources are disabled: {', '.join(disabled)}")
    else:
        sources = list_sources(conn, enabled_only=True)
    return [fetch_source(conn, source, fetcher, now=now) for source in sources]


def looks_like_html(fmt: SourceFormat, result: FetchResult) -> bool:
    """True if the download is an HTML page (an error or login page), not a list.

    Any format: the body opens with markup, which no list does. Line formats
    also: an HTML content type. A CSV or JSON list served as text/html still
    parses, because its body shows what it is.
    """
    if _HTML_START.match(result.head(_HEAD_BYTES)) is not None:
        return True
    media_type = (result.content_type or "").split(";", 1)[0].strip().lower()
    return fmt in LINE_FORMATS and media_type == "text/html"


def _count_rejection(
    conn: sqlite3.Connection, source_id: str, valid: int, parsed: int
) -> str | None:
    """Why a parsed response must not replace the Source's Sightings, if it must not."""
    if not valid:
        # A 200 with an HTML error page or an empty body must not wipe the Source's Sightings.
        return f"no valid indicators in response ({parsed} lines unparseable)"
    current = current_count(conn, source_id)
    if current >= COLLAPSE_MIN_CURRENT and valid < current * COLLAPSE_RATIO:
        return (
            f"only {valid} valid indicators against {current} current Sightings "
            f"(below {COLLAPSE_RATIO:.0%}); keeping the previous list"
        )
    return None


def _fail(
    conn: sqlite3.Connection, run: RecordedRun, source_id: str, error: str, *, now: datetime
) -> FetchOutcome:
    record_fetch_failure(conn, source_id, error, now=now)
    run.finish("failed", error=error)
    return FetchOutcome(source_id, "failed", error=error)
