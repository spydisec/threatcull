# SPDX-License-Identifier: AGPL-3.0-only
"""The ``source_pairs`` table: pairs of near-identical Sources and the operator's answers."""

from __future__ import annotations

import sqlite3

from threatcull.policy.groups import source_groups
from threatcull.store.sources import list_sources


def joined_pairs(conn: sqlite3.Connection) -> list[tuple[str, str]]:
    """The pairs the operator answered count as one list."""
    rows = conn.execute(
        "SELECT source_a, source_b FROM source_pairs WHERE answer = 'one' "
        "ORDER BY source_a, source_b"
    )
    return [(row["source_a"], row["source_b"]) for row in rows]


def load_groups(conn: sqlite3.Connection) -> dict[str, str]:
    """Every blocklist Source's group label (see ``policy.groups.source_groups``)."""
    return source_groups(list_sources(conn), joined_pairs(conn))
