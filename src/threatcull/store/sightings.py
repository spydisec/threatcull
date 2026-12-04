# SPDX-License-Identifier: AGPL-3.0-only
"""Sightings: which Source listed which Indicator, and when."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from datetime import datetime, timedelta

from threatcull.clock import epoch, ts
from threatcull.indicators import Indicator
from threatcull.store.db import transaction
from threatcull.store.errors import NotFoundError

# How the sightings table encodes a Sighting (ADR 0013), for queries elsewhere that join it.
#
# This module owns the encoding; other modules build their SQL from the fragments below
# instead of spelling it out. Every fragment assumes the query names the sightings table
# ``sg`` and the sources table ``src``, as JOIN_SOURCES does. Each one is plain SQL text
# with no parameters, so a caller can paste it into a query string.
#
# A Sighting the Source still lists is current. It has no last-seen time of its own: it
# counts as seen at its Source's last successful Fetch, so one write to the Source
# refreshes all of them. Times are stored as whole seconds since 1970 and come out of
# the fragments as the ISO 8601 text the rest of ThreatCull uses.

JOIN_SOURCES = "JOIN sources src ON src.num = sg.source_num"
"""Join clause that pairs each Sighting ``sg`` with its Source ``src``."""

CURRENT = "sg.last_seen IS NULL"
"""Condition: the Source still lists the Indicator of Sighting ``sg``."""

CURRENT_LAST_SEEN = "src.last_success_at"
"""Text time a current Sighting was last seen: its Source's last successful Fetch.

Use it only on rows that already pass CURRENT. It reads one column of ``src``, so
filters and aggregates over it cost the same as over the column itself.
"""


def as_text(expr: str) -> str:
    """SQL that turns ``expr``, a time as stored in the sightings table, into ISO 8601 text.

    ``expr`` may be a column or an aggregate over one, such as ``MIN(sg.first_seen)``.
    The result is NULL when ``expr`` is NULL.
    """
    return f"strftime('%Y-%m-%dT%H:%M:%S+00:00', {expr}, 'unixepoch')"


FIRST_SEEN = as_text("sg.first_seen")
"""Text time the Source of Sighting ``sg`` first listed its Indicator."""

EARLIEST_FIRST_SEEN = as_text("MIN(sg.first_seen)")
"""Aggregate: text time of the earliest FIRST_SEEN in the group."""

LAST_SEEN = f"COALESCE({as_text('sg.last_seen')}, {CURRENT_LAST_SEEN})"
"""Text time Sighting ``sg`` was last seen, current or not."""


def current_count(conn: sqlite3.Connection, source_id: str) -> int:
    """How many Indicators the Source currently lists; 0 for an unknown Source."""
    count: int = conn.execute(
        "SELECT COUNT(*) FROM sightings WHERE last_seen IS NULL AND source_num = "
        "(SELECT num FROM sources WHERE id = ?)",
        (source_id,),
    ).fetchone()[0]
    return count


def count_all(conn: sqlite3.Connection) -> int:
    """Rows in the sightings table: current and past Sightings of every Source."""
    count: int = conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0]
    return count


def stage_fetched(conn: sqlite3.Connection, indicators: Iterable[Indicator]) -> int:
    """Stream ``indicators`` into the TEMP table ``fetched``; returns how many distinct ones.

    Staging never touches Sightings: ``apply_fetched`` does that, so a Fetch that
    stages nothing valid can be dropped without harming the Source's current list.

    ``indicators`` is usually a lazy parse of a download, so this can take a
    while. The transaction is DEFERRED and writes only the TEMP database, so
    the main database's write lock is not held meanwhile: an operator's save
    on another connection goes through (only ``apply_fetched`` locks it).
    """
    with transaction(conn, begin="DEFERRED"):
        conn.execute(
            "CREATE TEMP TABLE IF NOT EXISTS fetched (value TEXT PRIMARY KEY, kind TEXT NOT NULL)"
        )
        conn.execute("DELETE FROM fetched")
        conn.executemany(
            "INSERT OR IGNORE INTO fetched (value, kind) VALUES (?, ?)",
            ((indicator.value, indicator.kind) for indicator in indicators),
        )
        staged: int = conn.execute("SELECT COUNT(*) FROM fetched").fetchone()[0]
    return staged


def apply_fetched(
    conn: sqlite3.Connection,
    source_id: str,
    *,
    now: datetime,
    etag: str | None,
    last_modified: str | None,
    content_sha256: str | None = None,
) -> tuple[int, int]:
    """Make the staged Indicators the Source's current Sightings. Returns (added, removed).

    ``content_sha256`` is the digest of the download these Indicators came from,
    stored with the resulting current count for :func:`same_content`. Leaving
    it out clears any stored digest, so the next Fetch parses in full.
    """
    stamp = ts(now)
    seen = epoch(now)
    with transaction(conn):
        source = conn.execute(
            "SELECT num, last_success_at FROM sources WHERE id = ?", (source_id,)
        ).fetchone()
        if source is None:
            raise NotFoundError(f"no Source with id {source_id!r}")
        num: int = source["num"]
        # An Indicator that left the list was last seen at the previous successful Fetch.
        previous = source["last_success_at"]
        last_seen = epoch(datetime.fromisoformat(previous)) if previous else seen
        conn.execute(
            "INSERT OR IGNORE INTO indicators (value, kind) SELECT value, kind FROM fetched"
        )
        # Look each staged value up in indicators once; the steps below then work on
        # integer ids instead of repeating the text join (3x faster on large lists).
        conn.execute("CREATE TEMP TABLE IF NOT EXISTS fetched_ids (id INTEGER PRIMARY KEY)")
        conn.execute("DELETE FROM fetched_ids")
        conn.execute(
            "INSERT INTO fetched_ids (id) "
            "SELECT i.id FROM fetched f JOIN indicators i ON i.value = f.value"
        )
        added: int = conn.execute(
            """
            SELECT COUNT(*) FROM fetched_ids f
            LEFT JOIN sightings s ON s.source_num = ? AND s.indicator_id = f.id
            WHERE s.indicator_id IS NULL OR s.last_seen IS NOT NULL
            """,
            (num,),
        ).fetchone()[0]
        # Only new Indicators and returning ones are written: a Sighting the Source
        # still lists stays untouched (its last-seen time is the Source's last success).
        conn.execute(
            """
            INSERT INTO sightings (source_num, indicator_id, first_seen, last_seen)
            SELECT ?, id, ?, NULL FROM fetched_ids WHERE true
            ON CONFLICT (source_num, indicator_id)
            DO UPDATE SET last_seen = NULL WHERE last_seen IS NOT NULL
            """,
            (num, seen),
        )
        removed = conn.execute(
            """
            UPDATE sightings SET last_seen = ?
            WHERE source_num = ? AND last_seen IS NULL
            AND indicator_id NOT IN (SELECT id FROM fetched_ids)
            """,
            (last_seen, num),
        ).rowcount
        conn.execute(
            """
            UPDATE sources SET etag = ?, last_modified = ?, last_success_at = ?,
                last_attempt_at = ?, last_error = NULL, content_sha256 = ?,
                content_current = (
                    SELECT COUNT(*) FROM sightings WHERE source_num = ? AND last_seen IS NULL
                )
            WHERE id = ?
            """,
            (etag, last_modified, stamp, stamp, content_sha256, num, source_id),
        )
        if added or removed:
            conn.execute("UPDATE sources SET last_changed_at = ? WHERE id = ?", (stamp, source_id))
        conn.execute("DELETE FROM fetched")
        conn.execute("DELETE FROM fetched_ids")
    return added, removed


def sightings_unchanged(conn: sqlite3.Connection, source_id: str) -> bool:
    """True when the Source still has the current Sightings its last apply left.

    False after a prune removed some (a Source disabled past the retention
    period), or when no apply has recorded a count yet (lists applied before
    2.3). The Fetch then asks for the full list instead of trusting a 304 or
    an unchanged hash.
    """
    row = conn.execute(
        "SELECT content_current, "
        "(SELECT COUNT(*) FROM sightings WHERE source_num = sources.num AND last_seen IS NULL) "
        "AS current_count FROM sources WHERE id = ?",
        (source_id,),
    ).fetchone()
    return row is not None and row["content_current"] == row["current_count"]


def same_content(conn: sqlite3.Connection, source_id: str, content_sha256: str) -> bool:
    """True when ``content_sha256`` matches the download last applied for the Source.

    The Source's current Sightings must also still number what that apply left
    (:func:`sightings_unchanged`), so Sightings pruned since force a full parse.
    """
    row = conn.execute("SELECT content_sha256 FROM sources WHERE id = ?", (source_id,)).fetchone()
    if row is None or row["content_sha256"] != content_sha256:
        return False
    return sightings_unchanged(conn, source_id)


def record_fetch_success(
    conn: sqlite3.Connection,
    source_id: str,
    indicators: Iterable[Indicator],
    *,
    now: datetime,
    etag: str | None,
    last_modified: str | None,
) -> tuple[int, int]:
    """Make ``indicators`` the Source's current Sightings. Returns (added, removed)."""
    with transaction(conn):
        stage_fetched(conn, indicators)
        return apply_fetched(conn, source_id, now=now, etag=etag, last_modified=last_modified)


def record_not_modified(
    conn: sqlite3.Connection,
    source_id: str,
    *,
    now: datetime,
    validators: tuple[str | None, str | None] | None = None,
) -> None:
    """Record a Fetch that found the list unchanged.

    The Source's current Sightings were last seen at its ``last_success_at``, so
    moving that one value refreshes all of them: no Sighting is written.

    ``validators`` is a new (ETag, Last-Modified) pair to store: a download whose
    content was unchanged still carries the server's latest validators.
    """
    stamp = ts(now)
    with transaction(conn):
        conn.execute(
            "UPDATE sources SET last_success_at = ?, last_attempt_at = ?, last_error = NULL "
            "WHERE id = ?",
            (stamp, stamp, source_id),
        )
        if validators is not None:
            conn.execute(
                "UPDATE sources SET etag = ?, last_modified = ? WHERE id = ?",
                (*validators, source_id),
            )


def record_fetch_failure(
    conn: sqlite3.Connection, source_id: str, error: str, *, now: datetime
) -> None:
    conn.execute(
        "UPDATE sources SET last_attempt_at = ?, last_error = ? WHERE id = ?",
        (ts(now), error, source_id),
    )


def prune(conn: sqlite3.Connection, *, now: datetime, retention_days: int) -> int:
    """Delete Sightings older than the retention period and Indicators nobody lists.

    A Sighting whose Indicator left the list is as old as its ``last_seen``. One the
    Source still lists is as old as the Source's last successful Fetch, which stops
    moving when the Source is disabled or keeps failing.
    """
    cutoff = now - timedelta(days=retention_days)
    with transaction(conn):
        deleted = conn.execute(
            "DELETE FROM sightings WHERE last_seen < ?", (epoch(cutoff),)
        ).rowcount
        deleted += conn.execute(
            "DELETE FROM sightings WHERE last_seen IS NULL AND source_num IN "
            "(SELECT num FROM sources WHERE last_success_at < ?)",
            (ts(cutoff),),
        ).rowcount
        conn.execute(
            "DELETE FROM indicators WHERE NOT EXISTS "
            "(SELECT 1 FROM sightings s WHERE s.indicator_id = indicators.id)"
        )
    return deleted
