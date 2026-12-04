# SPDX-License-Identifier: AGPL-3.0-only
"""Database upkeep: the steps a Compile runs when it finishes, and ``db compact``.

The Compile's steps are best effort: a failure is logged and never fails the Compile.
"""

from __future__ import annotations

import logging
import sqlite3

# PRAGMA optimize reads at most this many rows per index when it re-analyses,
# so its cost stays small however many Sightings there are. A PRAGMA takes no
# parameters, so the statement is built once from the constant.
ANALYSIS_LIMIT = 1000
_SET_ANALYSIS_LIMIT = f"PRAGMA analysis_limit = {ANALYSIS_LIMIT:d}"
# Moves the write-ahead log into the database and empties the log file.
_EMPTY_WRITE_AHEAD_LOG = "PRAGMA wal_checkpoint(TRUNCATE)"

log = logging.getLogger(__name__)


def optimize_database(conn: sqlite3.Connection) -> None:
    """Refresh SQLite's query-planner statistics after a Compile.

    The tables grow from nothing to millions of rows on a first run; without
    statistics the planner keeps guessing from the empty database.
    """
    try:
        conn.execute(_SET_ANALYSIS_LIMIT)
        conn.execute("PRAGMA optimize")
    except sqlite3.Error:
        log.warning("PRAGMA optimize after the Compile failed", exc_info=True)


def trim_write_ahead_log(conn: sqlite3.Connection) -> None:
    """Move the write-ahead log into the database and empty the log file.

    SQLite never shrinks the log by itself: after one large Fetch it stays at its
    largest size for good. With a reader in the way SQLite reports the checkpoint
    as busy, and the next Compile tries again.
    """
    try:
        conn.execute(_EMPTY_WRITE_AHEAD_LOG)
    except sqlite3.Error:
        log.warning("emptying the write-ahead log after the Compile failed", exc_info=True)


def compact(conn: sqlite3.Connection) -> None:
    """Rewrite the database file without the space deleted rows left, then empty the log.

    SQLite builds the compacted copy next to the database before it replaces it, so the
    disk needs room for a second copy. The caller keeps every other connection away.
    Unlike the Compile's upkeep, a failure raises ``sqlite3.Error``.
    """
    conn.execute("VACUUM")
    conn.execute(_EMPTY_WRITE_AHEAD_LOG)
