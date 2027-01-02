# SPDX-License-Identifier: AGPL-3.0-only
"""Compile Stats: how much a Compile cleaned up, for the dashboard and its history.

This module counts them; ``store.runs`` defines CompileStats and records it with the Run.
The counts come from the TEMP ``scored`` table after ``mark_allowlisted`` has flagged
it, so the numbers describe exactly the Indicators this Compile scored.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping
from itertools import combinations
from typing import get_args

from threatcull.indicators import SourceKind
from threatcull.policy.scoring import (
    HOME_NETWORK,
    NOT_EXCLUDED,
    decode_categories,
    decode_source_ids,
    tier_for,
)
from threatcull.store.runs import CompileStats, SourcePair, SourceShare, newest_invalid_counts
from threatcull.store.settings import Settings
from threatcull.store.sightings import count_all
from threatcull.store.sources import list_sources
from threatcull.tiers import TIERS

KINDS: tuple[str, ...] = get_args(SourceKind)


def compile_stats(conn: sqlite3.Connection, settings: Settings) -> CompileStats:
    listed = unique = allowlisted = home = ranges = 0
    tiers: Counter[str] = Counter(dict.fromkeys(TIERS, 0))
    kinds: dict[str, Counter[str]] = {kind: Counter(dict.fromkeys(TIERS, 0)) for kind in KINDS}
    categories: dict[str, Counter[str]] = {kind: Counter() for kind in KINDS}
    entries: Counter[str] = Counter()
    only: Counter[str] = Counter()
    shared: Counter[tuple[str, str]] = Counter()
    # SQLite groups the rows: Indicators that share a kind, score, set of Sources,
    # categories and Allowlist result count the same way, so Python handles one row per
    # group instead of one per Indicator.
    groups = conn.execute(
        "SELECT kind, score, source_ids, categories, allowlisted, COUNT(*) AS n FROM scored "
        "GROUP BY kind, score, source_ids, categories, allowlisted"
    )
    for row in groups:
        n: int = row["n"]
        ids = decode_source_ids(row["source_ids"])
        unique += n
        listed += n * len(ids)
        for source_id in ids:
            entries[source_id] += n
        if len(ids) == 1:
            only[ids[0]] += n
        else:
            for pair in combinations(ids, 2):  # ids are sorted, so each pair has one order
                shared[pair] += n
        if row["allowlisted"] == HOME_NETWORK:
            home += n
        elif row["allowlisted"] != NOT_EXCLUDED:
            allowlisted += n
        elif row["kind"] == "cidr":
            ranges += n
        elif (tier := tier_for(row["score"], settings)) is not None:
            kind = row["kind"]
            tiers[tier] += n
            kinds[kind][tier] += n
            for category in decode_categories(row["categories"]):
                categories[kind][category] += n
    closest = _closest(shared)
    return CompileStats(
        listed=listed,
        unique=unique,
        rejected=_rejected(conn),
        allowlisted=allowlisted,
        home=home,
        ranges=ranges,
        tiers=dict(tiers),
        sources={
            sid: SourceShare(entries[sid], only[sid], *closest.get(sid, (None, 0)))
            for sid in sorted(entries)
        },
        kinds={kind: dict(counts) for kind, counts in kinds.items()},
        categories={kind: dict(counts) for kind, counts in categories.items()},
        sightings=count_all(conn),
        source_kinds={s.id: s.kind for s in list_sources(conn) if s.id in entries},
        pairs=tuple(
            SourcePair(a, b, n, n / min(entries[a], entries[b]))
            for (a, b), n in sorted(shared.items())
        ),
    )


def _closest(shared: Mapping[tuple[str, str], int]) -> dict[str, tuple[str, int]]:
    """Each Source's partner with the most shared entries; a tie goes to the smaller id."""
    closest: dict[str, tuple[str, int]] = {}
    # In sorted order every Source meets its partners from the smallest id up.
    for (a, b), n in sorted(shared.items()):
        for source_id, partner in ((a, b), (b, a)):
            if source_id not in closest or n > closest[source_id][1]:
                closest[source_id] = (partner, n)
    return closest


def _rejected(conn: sqlite3.Connection) -> int:
    """Invalid lines in the newest Fetch (that counted lines) of each enabled blocklist."""
    enabled = {s.id for s in list_sources(conn, enabled_only=True, role="blocklist")}
    invalid = newest_invalid_counts(conn)
    return sum(count for source_id, count in invalid.items() if source_id in enabled)
