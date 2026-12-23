# SPDX-License-Identifier: AGPL-3.0-only
"""Confidence Score (distinct groups of Sources agreeing) and Tiers."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from threatcull.clock import ts
from threatcull.indicators import IndicatorKind
from threatcull.store import sightings
from threatcull.store.outputs import OutputSpec
from threatcull.store.settings import Settings
from threatcull.tiers import Tier

# The TEMP table ``scored``: one row per Indicator that has a Confidence Score.
#
# Lifetime: ``create_scored_table`` builds it and ``drop_scored_table`` removes it. As a TEMP
# table it exists only on the connection that built it, so every reader must use the
# connection that ran the Compile. One ``scored`` table exists per connection at a time:
# building it again replaces the old one. Temp storage stays on disk (SQLite's default),
# so millions of Indicators never have to fit in Python memory.
#
# Columns (``create_scored_table`` fills all of them):
#   value        TEXT  the Indicator
#   kind         TEXT  its IndicatorKind
#   score        INT   Confidence Score: distinct groups of Sources listing it
#                      (``policy.groups``)
#   source_ids   TEXT  comma-joined ids of the Sources listing it, in no order
#                      (read it with ``decode_source_ids``)
#   categories   TEXT  comma-joined distinct categories of those Sources (``HAS_ANY_CATEGORY``
#                      tests it in SQL, ``encode_categories`` writes it)
#   first_seen   TEXT  earliest Sighting, as ISO 8601 text
#   last_seen    TEXT  latest successful Fetch among those Sources, as ISO 8601 text
#   allowlisted  INT   NOT_EXCLUDED, ALLOWLISTED or HOME_NETWORK
#
# Writers: after ``create_scored_table`` only ``outputs.stream.mark_allowlisted`` writes, and
# only the ``allowlisted`` column. Every other module reads: ``outputs.stream`` selects the
# Outputs and the own-network hits, ``policy.stats`` counts the Compile Stats. A reader that
# builds ScoredIndicators selects ``INDICATOR_COLUMNS`` and passes each row to ``to_scored``.
#
# A current Sighting was last seen at its Source's last successful Fetch, so the Active Window
# and the Stale limit both test that time (store.sightings owns that encoding).
# Values of ``scored.allowlisted``. An own-network entry wins over the Allowlist when both
# match, so a row is HOME_NETWORK whenever an own-network entry matches it.
NOT_EXCLUDED = 0
ALLOWLISTED = 1
HOME_NETWORK = 2

# Every blocklist Source's group label, from the JSON object bound to ``:groups``. A Source
# missing from it would score nothing, so callers pass ``source_pairs.load_groups``.
_WITH_GROUPS = "WITH grp(id, label) AS MATERIALIZED (SELECT key, value FROM json_each(:groups))"

_CREATE_SCORED = f"""
    CREATE TEMP TABLE scored AS
    {_WITH_GROUPS}
    SELECT i.value, i.kind, COUNT(DISTINCT grp.label) AS score,
        GROUP_CONCAT(src.id) AS source_ids, GROUP_CONCAT(DISTINCT src.category) AS categories,
        {sightings.EARLIEST_FIRST_SEEN} AS first_seen,
        MAX({sightings.CURRENT_LAST_SEEN}) AS last_seen, {NOT_EXCLUDED:d} AS allowlisted
    FROM sightings sg
    {sightings.JOIN_SOURCES}
    JOIN grp ON grp.id = src.id
    JOIN indicators i ON i.id = sg.indicator_id
    WHERE src.enabled = 1 AND src.role = 'blocklist' AND {sightings.CURRENT}
        AND {sightings.CURRENT_LAST_SEEN} >= :window_start
        AND {sightings.CURRENT_LAST_SEEN} >= :stale_cutoff
    GROUP BY i.id
"""  # noqa: S608 (only module constants are interpolated)

_SCORED_ONE = f"""
    {_WITH_GROUPS}
    SELECT i.value, i.kind, COUNT(DISTINCT grp.label) AS score,
        GROUP_CONCAT(src.id) AS source_ids, GROUP_CONCAT(DISTINCT src.category) AS categories,
        {sightings.EARLIEST_FIRST_SEEN} AS first_seen,
        MAX({sightings.CURRENT_LAST_SEEN}) AS last_seen
    FROM indicators i
    JOIN sightings sg ON sg.indicator_id = i.id
    {sightings.JOIN_SOURCES}
    JOIN grp ON grp.id = src.id
    WHERE i.value = :value AND src.enabled = 1 AND src.role = 'blocklist'
        AND {sightings.CURRENT}
        AND {sightings.CURRENT_LAST_SEEN} >= :window_start
        AND {sightings.CURRENT_LAST_SEEN} >= :stale_cutoff
    GROUP BY i.id
"""  # noqa: S608 (only module constants are interpolated)

# The ``scored`` columns ``to_scored`` reads.
INDICATOR_COLUMNS = "value, kind, score, source_ids, categories, first_seen, last_seen"

# SQL condition on a ``scored`` row: its ``categories`` hold at least one name from the JSON
# array bound to ``:categories``. Commas wrap both sides, so "c2" never matches "c2x".
HAS_ANY_CATEGORY = """EXISTS (
    SELECT 1 FROM json_each(:categories) AS wanted
    WHERE instr(',' || scored.categories || ',', ',' || wanted.value || ',') > 0
)"""


@dataclass(frozen=True, slots=True)
class ScoredIndicator:
    value: str
    kind: IndicatorKind
    score: int
    tier: Tier
    source_ids: tuple[str, ...]
    categories: frozenset[str]
    first_seen: str
    last_seen: str


def tier_for(score: int, settings: Settings) -> Tier | None:
    if score >= settings.tier_high:
        return "high"
    if score >= settings.tier_medium:
        return "medium"
    if score >= 1:
        return "low"
    return None


def min_score(tier: Tier, settings: Settings) -> int:
    """The lowest Confidence Score whose Tier ranks at least ``tier``."""
    return {"high": settings.tier_high, "medium": settings.tier_medium, "low": 1}[tier]


def output_floor(spec: OutputSpec, settings: Settings) -> int:
    """The lowest Confidence Score ``spec`` publishes: its Tier and its minimum both apply."""
    return max(min_score(spec.min_tier, settings), spec.min_lists or 1)


def create_scored_table(
    conn: sqlite3.Connection, *, now: datetime, settings: Settings, groups: Mapping[str, str]
) -> None:
    """(Re)build the TEMP table ``scored`` on ``conn``, as the comment above ``_CREATE_SCORED``
    describes. ``groups`` maps every blocklist Source id to its group label."""
    conn.execute("DROP TABLE IF EXISTS temp.scored")
    conn.execute(_CREATE_SCORED, _parameters(now, settings, groups))
    # Every Output reads ``scored`` strongest first (see ``outputs.stream._SELECT``).
    # Sorting once into a covering index, instead of once per Output, made writing a
    # 600k-entry Output take about 1 s instead of 9 s in scripts/bench.py.
    conn.execute(
        "CREATE INDEX temp.scored_order ON scored "
        "(score DESC, last_seen DESC, value, allowlisted, kind, categories, source_ids, "
        "first_seen)"
    )


def drop_scored_table(conn: sqlite3.Connection) -> None:
    """Drop the TEMP table ``scored`` from ``conn``, if it exists."""
    conn.execute("DROP TABLE IF EXISTS temp.scored")


def decode_source_ids(text: str) -> tuple[str, ...]:
    """The Source ids in a ``scored.source_ids`` value, sorted and without repeats."""
    return tuple(sorted(set(text.split(","))))


def encode_categories(categories: Iterable[str]) -> str:
    """``categories`` in the ``scored.categories`` encoding, sorted."""
    return ",".join(sorted(categories))


def decode_categories(text: str) -> frozenset[str]:
    """The categories in a ``scored.categories`` value."""
    return frozenset(text.split(","))


def to_scored(row: sqlite3.Row, settings: Settings) -> ScoredIndicator | None:
    """Build a ScoredIndicator from a row with ``INDICATOR_COLUMNS``, or None if it has no Tier."""
    tier = tier_for(row["score"], settings)
    if tier is None:
        return None
    return ScoredIndicator(
        value=row["value"],
        kind=row["kind"],
        score=row["score"],
        tier=tier,
        source_ids=decode_source_ids(row["source_ids"]),
        categories=decode_categories(row["categories"]),
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
    )


def scored_indicators(
    conn: sqlite3.Connection,
    *,
    now: datetime,
    settings: Settings,
    groups: Mapping[str, str],
    value: str,
) -> list[ScoredIndicator]:
    """Score the Indicators with ``value`` from enabled, fresh Sources' in-window Sightings.

    The lookup asks for one value. Compile scores every Indicator in the ``scored``
    table instead (see ``create_scored_table`` and ``outputs.stream``).
    """
    parameters = {**_parameters(now, settings, groups), "value": value}
    rows = conn.execute(_SCORED_ONE, parameters).fetchall()
    return [item for item in (to_scored(row, settings) for row in rows) if item is not None]


def _parameters(now: datetime, settings: Settings, groups: Mapping[str, str]) -> dict[str, str]:
    return {
        "groups": json.dumps(groups),
        "window_start": ts(now - timedelta(days=settings.active_window_days)),
        "stale_cutoff": ts(now - timedelta(hours=settings.stale_after_hours)),
    }
