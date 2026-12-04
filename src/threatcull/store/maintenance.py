# SPDX-License-Identifier: AGPL-3.0-only
"""Database upkeep the Compile runs when it finishes.

Both steps are best effort: a failure is logged and never fails the Compile.
"""

from __future__ import annotations

import logging
import sqlite3

# PRAGMA optimize reads at most this many rows per index when it re-analyses,
# so its cost stays small however many Sightings there are. A PRAGMA takes no
# parameters, so the statement is built once from the constant.
ANALYSIS_LIMIT = 1000
_SET_ANALYSIS_LIMIT = f"PRAGMA analysis_limit = {ANALYSIS_LIMIT:d}"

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
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        log.warning("emptying the write-ahead log after the Compile failed", exc_info=True)
