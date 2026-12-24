# SPDX-License-Identifier: AGPL-3.0-only
"""'Why is this listed?' — explain one Indicator."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from threatcull.indicators import Indicator, IndicatorKind, normalize
from threatcull.outputs.stream import qualifying_outputs
from threatcull.policy.allowlist import Allowlist
from threatcull.policy.scoring import scored_indicators
from threatcull.store import sightings as sightings_sql
from threatcull.store.allowlist import (
    AllowlistEntry,
    builtin_entries,
    mine_entries,
    operator_entries,
)
from threatcull.store.db import transaction
from threatcull.store.outputs import list_outputs
from threatcull.store.settings import load_settings
from threatcull.store.source_pairs import load_groups
from threatcull.tiers import Tier


@dataclass(frozen=True, slots=True)
class SightingView:
    source_id: str
    source_name: str
    enabled: bool
    current: bool
    first_seen: str
    last_seen: str
    # An allowlist Source's Sighting puts the Indicator on the Built-in Allowlist; it
    # never counts towards the score.
    allowlist: bool = False


# The longest value the web page and the API look up; longer input gets an error.
LOOKUP_MAX_LENGTH = 512

Verdict = Literal["allowlisted", "published", "range", "listed", "not_listed"]


@dataclass(frozen=True, slots=True)
class LookupResult:
    value: str
    kind: IndicatorKind
    sightings: tuple[SightingView, ...]
    score: int
    tier: Tier | None
    allowlisted_by: AllowlistEntry | None
    eligible_outputs: tuple[str, ...]
    # The names of the Sources behind the score that count as one list together, one
    # tuple per group of two or more.
    counted_as_one: tuple[tuple[str, ...], ...] = ()

    @property
    def verdict(self) -> Verdict:
        """What happens to this Indicator, checked in this order.

        ``allowlisted``: an Allowlist entry (your own network included) keeps it out of
        every Output. ``published``: at least one Output qualifies it. ``range``: a
        listed CIDR, which Outputs leave out because they hold single addresses only.
        ``listed``: it has a score but no Output qualifies it. ``not_listed``: it has
        no score.
        """
        if self.allowlisted_by is not None:
            return "allowlisted"
        if self.eligible_outputs:
            return "published"
        if self.kind == "cidr" and self.score:
            return "range"
        if self.score:
            return "listed"
        return "not_listed"

    @property
    def score_text(self) -> str:
        """``score 3 (high)``, or ``score 0 (not listed)`` without a Tier."""
        return f"score {self.score} ({self.tier or 'not listed'})"

    @property
    def count_text(self) -> str:
        """Why the score is lower than the number of lists, or ``""`` when it isn't."""
        if not self.counted_as_one:
            return ""
        # Each group adds 1 to the score, so its other members are the difference.
        lists = self.score + sum(len(names) - 1 for names in self.counted_as_one)
        groups = "; ".join(
            f"{', '.join(names[:-1])} and {names[-1]} count as one" for names in self.counted_as_one
        )
        return f"In {lists} lists, counted as {self.score}: {groups}"

    @property
    def allowlist_text(self) -> str:
        """Which Allowlist entry matched and its note, or ``not allowlisted``."""
        entry = self.allowlisted_by
        if entry is None:
            return "not allowlisted"
        return (
            f"allowlisted by {entry.value}: {entry.note}"
            if entry.note
            else f"allowlisted by {entry.value}"
        )


# Every Sighting of one Indicator, with its Source. Built once from the store.sightings
# fragments; the Indicator value is the only parameter.
_SIGHTINGS_OF = f"""
    SELECT src.id, src.name, src.enabled, src.role, {sightings_sql.CURRENT} AS current,
        {sightings_sql.FIRST_SEEN} AS first_seen, {sightings_sql.LAST_SEEN} AS last_seen
    FROM indicators i
    JOIN sightings sg ON sg.indicator_id = i.id
    {sightings_sql.JOIN_SOURCES}
    WHERE i.value = ? ORDER BY src.name
"""  # noqa: S608 (only module constants are interpolated)


def _counted_as_one(
    source_ids: tuple[str, ...], groups: Mapping[str, str], names: Mapping[str, str]
) -> tuple[tuple[str, ...], ...]:
    """The names behind each group label that two or more of ``source_ids`` share."""
    members: dict[str, list[str]] = {}
    for source_id in source_ids:
        members.setdefault(groups[source_id], []).append(names[source_id])
    shared = (tuple(sorted(m, key=str.casefold)) for m in members.values() if len(m) > 1)
    return tuple(sorted(shared, key=lambda group: [name.casefold() for name in group]))


def lookup(conn: sqlite3.Connection, raw: str, *, now: datetime) -> LookupResult | None:
    """Explain one IP, CIDR or domain.

    ``eligible_outputs`` means the Indicator qualifies by kind, Tier and category; an
    Output with ``max_entries`` may still cut it during Compile.
    """
    indicator = normalize(raw, "ip") or normalize(raw, "domain")
    if indicator is None:
        return None
    # One snapshot, so a Fetch that commits meanwhile can't add a Source to the score that
    # the Sightings don't name.
    with transaction(conn, begin="DEFERRED"):
        return _explain(conn, indicator, now=now)


def _explain(conn: sqlite3.Connection, indicator: Indicator, *, now: datetime) -> LookupResult:
    rows = conn.execute(_SIGHTINGS_OF, (indicator.value,))
    sightings = tuple(
        SightingView(
            r["id"],
            r["name"],
            bool(r["enabled"]),
            bool(r["current"]),
            r["first_seen"],
            r["last_seen"],
            r["role"] == "allowlist",
        )
        for r in rows
    )
    settings = load_settings(conn)
    groups = load_groups(conn)
    matches = scored_indicators(
        conn, now=now, settings=settings, groups=groups, value=indicator.value
    )
    scored = matches[0] if matches else None
    # The operator's own network first, so the reason reads "My network: <note>".
    allowlisted_by = Allowlist(mine_entries(conn)).match(
        indicator.value, indicator.kind
    ) or Allowlist([*operator_entries(conn), *builtin_entries(conn)]).match(
        indicator.value, indicator.kind
    )
    eligible: tuple[str, ...] = ()
    if scored is not None and allowlisted_by is None:
        eligible = qualifying_outputs(conn, scored, list_outputs(conn), settings)
    return LookupResult(
        value=indicator.value,
        kind=indicator.kind,
        sightings=sightings,
        score=scored.score if scored else 0,
        tier=scored.tier if scored else None,
        allowlisted_by=allowlisted_by,
        eligible_outputs=eligible,
        counted_as_one=_counted_as_one(
            scored.source_ids, groups, {s.source_id: s.source_name for s in sightings}
        )
        if scored
        else (),
    )


def output_labels(conn: sqlite3.Connection, names: tuple[str, ...]) -> tuple[str, ...]:
    """Eligible Output names, each with its ``max_entries`` cap when it has one.

    Qualifying by kind/Tier/category doesn't guarantee publication: an Output
    with a cap may still cut the Indicator during Compile, so show the cap. An
    Output no Compile has published yet is marked as such: its feed has no file.
    """
    specs = {spec.name: spec for spec in list_outputs(conn)}
    labels = []
    for name in names:
        spec = specs.get(name)
        notes = []
        if spec is not None and spec.max_entries:
            notes.append(f"cap {spec.max_entries}")
        if spec is not None and not spec.last_published_at:
            notes.append("not published yet")
        labels.append(f"{name} ({', '.join(notes)})" if notes else name)
    return tuple(labels)
