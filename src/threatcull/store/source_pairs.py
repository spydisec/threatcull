# SPDX-License-Identifier: AGPL-3.0-only
"""The ``source_pairs`` table: pairs of near-identical Sources and the operator's answers.

A row without an answer is an open question. Every ok or blocked Compile opens and closes
questions (:func:`refresh_questions`); only :func:`answer_pair` writes an answer, and only
an answer changes how Sources are grouped.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from threatcull.policy.groups import source_groups
from threatcull.store.db import transaction
from threatcull.store.runs import CompileStats
from threatcull.store.sources import Source, get_source, list_sources

PairAnswer = Literal["one", "separate"]

# The overlap is the share of the smaller list's entries that the larger one also has.
# The gap between the two limits stops a question appearing and disappearing daily.
ASK_AT = 0.90
CLOSE_BELOW = 0.80
MIN_ENTRIES = 100  # in the smaller list: small lists overlap by chance


@dataclass(frozen=True, slots=True)
class PairQuestion:
    """Two Sources ThreatCull asked about or the operator answered; ``a`` is the smaller id."""

    a: str
    b: str
    answer: PairAnswer | None  # None while the question is open
    overlap: float | None  # when last asked; None for an answer that came without a question


def list_pairs(conn: sqlite3.Connection) -> list[PairQuestion]:
    """The open questions that still apply and every answered pair, sorted by Source ids.

    A question stops applying when a Source is disabled or another answer joins the pair.
    It is left out here at once; the next Compile deletes it.
    """
    sources = _enabled_blocklists(conn)
    groups = load_groups(conn)
    return [
        pair
        for pair in _all_pairs(conn)
        if pair.answer is not None or _can_ask(pair.a, pair.b, sources, groups)
    ]


def answer_pair(conn: sqlite3.Connection, a: str, b: str, answer: PairAnswer) -> None:
    """Save whether two Sources count as one list; the order of ``a`` and ``b`` is free.

    Raises ``NotFoundError`` for an unknown Source and ``ValueError`` for a pair that
    can't be one list.
    """
    with transaction(conn):
        first, second = get_source(conn, min(a, b)), get_source(conn, max(a, b))
        if first.id == second.id:
            raise ValueError("a pair needs two different Sources")
        if "allowlist" in (first.role, second.role):
            raise ValueError("an allowlist does not count towards the score")
        if first.kind != second.kind:
            raise ValueError("one lists IPs and the other lists domains")
        conn.execute(
            "INSERT INTO source_pairs (source_a, source_b, answer) VALUES (?, ?, ?) "
            "ON CONFLICT (source_a, source_b) DO UPDATE SET answer = excluded.answer",
            (first.id, second.id, answer),
        )


def refresh_questions(conn: sqlite3.Connection, stats: CompileStats) -> None:
    """Open and close questions from the shared entries this Compile counted.

    Answered pairs never change. An open question about a Source this Compile left out
    (Stale) stays as it is.
    """
    overlaps = {(pair.a, pair.b): pair.overlap for pair in stats.pairs}
    with transaction(conn):
        sources = _enabled_blocklists(conn)
        groups = load_groups(conn)
        known = _all_pairs(conn)
        for pair in known:
            if pair.answer is not None:
                continue
            key = (pair.a, pair.b)
            compared = pair.a in stats.sources and pair.b in stats.sources
            overlap = overlaps.get(key, 0.0) if compared else pair.overlap
            if not _can_ask(*key, sources, groups) or (
                overlap is not None and overlap < CLOSE_BELOW
            ):
                conn.execute("DELETE FROM source_pairs WHERE source_a = ? AND source_b = ?", key)
            else:
                conn.execute(
                    "UPDATE source_pairs SET overlap = ? WHERE source_a = ? AND source_b = ?",
                    (overlap, *key),
                )
        existing = {(pair.a, pair.b) for pair in known}
        for (a, b), overlap in overlaps.items():
            smaller = min(stats.sources[a].entries, stats.sources[b].entries)
            if (
                overlap >= ASK_AT
                and smaller >= MIN_ENTRIES
                and (a, b) not in existing
                and _can_ask(a, b, sources, groups)
            ):
                conn.execute(
                    "INSERT INTO source_pairs (source_a, source_b, overlap) VALUES (?, ?, ?)",
                    (a, b, overlap),
                )


def _all_pairs(conn: sqlite3.Connection) -> list[PairQuestion]:
    rows = conn.execute(
        "SELECT source_a, source_b, answer, overlap FROM source_pairs ORDER BY source_a, source_b"
    )
    return [PairQuestion(*row) for row in rows]


def _enabled_blocklists(conn: sqlite3.Connection) -> dict[str, Source]:
    return {s.id: s for s in list_sources(conn, enabled_only=True, role="blocklist")}


def _can_ask(a: str, b: str, sources: Mapping[str, Source], groups: Mapping[str, str]) -> bool:
    """Two enabled blocklists of one kind that don't already count as one."""
    return (
        a in sources
        and b in sources
        and sources[a].kind == sources[b].kind
        and groups[a] != groups[b]
    )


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
