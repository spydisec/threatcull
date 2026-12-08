# SPDX-License-Identifier: AGPL-3.0-only
"""Allowlist entries: operator-supplied and Built-in (from allowlist Sources).

An operator entry flagged ``mine`` is the operator's own network: it stays out of every
Output like any entry, and a Compile also reports when an upstream Source lists it.
"""

from __future__ import annotations

import ipaddress
import sqlite3
from dataclasses import dataclass
from datetime import datetime

from threatcull.clock import ts
from threatcull.indicators import Indicator, IndicatorKind, normalize, not_an_indicator
from threatcull.listfile import ImportReport, ListLine, apply_lines
from threatcull.store import sightings
from threatcull.store.db import transaction
from threatcull.store.errors import AlreadyExistsError, NotFoundError


@dataclass(frozen=True, slots=True)
class AllowlistEntry:
    value: str
    kind: IndicatorKind
    note: str
    origin: str
    mine: bool = False


MINE_ORIGIN = "mine"
PRIVATE_MESSAGE = (
    "private and special-purpose addresses are never published; no allowlist entry is needed"
)


def normalize_allow_value(raw: str) -> Indicator:
    indicator = normalize(raw, "ip") or normalize(raw, "domain")
    if indicator is None:
        if _is_private(raw.strip()):
            raise ValueError(f"{raw.strip()!r}: {PRIVATE_MESSAGE}")
        raise ValueError(not_an_indicator(raw))
    return indicator


def _is_private(text: str) -> bool:
    try:
        return not ipaddress.ip_network(text, strict=False).is_global
    except ValueError:
        return False


_INSERT = "INSERT INTO allowlist (value, kind, note, created_at, mine) VALUES (?, ?, ?, ?, ?) "
_INSERT_OR_UPDATE = (
    _INSERT + "ON CONFLICT (value) DO UPDATE SET note = excluded.note, mine = excluded.mine"
)
_INSERT_IF_NEW = _INSERT + "ON CONFLICT (value) DO NOTHING"


def add_entry(
    conn: sqlite3.Connection,
    raw: str,
    note: str = "",
    *,
    mine: bool = False,
    now: datetime,
    replace: bool = True,
) -> AllowlistEntry:
    """Add an entry; one already present takes the new note and flag, unless ``replace`` is
    False, which raises ``AlreadyExistsError`` and leaves the entry as it is."""
    indicator = normalize_allow_value(raw)
    # One statement either way, so two requests adding the same new value cannot both pass
    # a separate existence check and have the second overwrite the first.
    added = conn.execute(
        _INSERT_OR_UPDATE if replace else _INSERT_IF_NEW,
        (indicator.value, indicator.kind, note, ts(now), int(mine)),
    )
    if not replace and added.rowcount == 0:
        raise AlreadyExistsError(
            f"{indicator.value} is already on the allowlist; remove it first to change its note"
        )
    return AllowlistEntry(indicator.value, indicator.kind, note, "operator", mine)


def set_mine(conn: sqlite3.Connection, raw: str, mine: bool) -> None:
    """Flag (or unflag) an existing entry as the operator's own network."""
    value = normalize_allow_value(raw).value
    if (
        conn.execute("UPDATE allowlist SET mine = ? WHERE value = ?", (int(mine), value)).rowcount
        == 0
    ):
        raise NotFoundError(f"{value} is not on the Allowlist")


def import_entries(
    conn: sqlite3.Connection, lines: list[ListLine], *, mine: bool = False, now: datetime
) -> ImportReport:
    """Add every new value from an uploaded list in one transaction. Values already on
    the Allowlist keep their note; with ``mine`` they are flagged as My network too (a
    flag is never cleared here)."""

    def mark(value: str) -> bool:
        return (
            conn.execute(
                "UPDATE allowlist SET mine = 1 WHERE value = ? AND mine = 0", (value,)
            ).rowcount
            > 0
        )

    with transaction(conn):
        return apply_lines(
            lines,
            normalize=normalize_allow_value,
            existing={entry.value for entry in operator_entries(conn)},
            insert=lambda raw, note: add_entry(conn, raw, note, mine=mine, now=now),
            mark=mark if mine else None,
        )


def remove_entry(conn: sqlite3.Connection, raw: str) -> None:
    value = normalize_allow_value(raw).value
    if conn.execute("DELETE FROM allowlist WHERE value = ?", (value,)).rowcount == 0:
        raise NotFoundError(f"{value} is not on the Allowlist")


def operator_entries(conn: sqlite3.Connection) -> list[AllowlistEntry]:
    rows = conn.execute("SELECT value, kind, note, mine FROM allowlist ORDER BY value")
    return [
        AllowlistEntry(r["value"], r["kind"], r["note"], "operator", bool(r["mine"])) for r in rows
    ]


def mine_entries(conn: sqlite3.Connection) -> list[AllowlistEntry]:
    """The operator's own network, noted so a match reads "My network: <note>"."""
    rows = conn.execute("SELECT value, kind, note FROM allowlist WHERE mine = 1 ORDER BY value")
    return [
        AllowlistEntry(
            r["value"],
            r["kind"],
            f"My network: {r['note']}" if r["note"] else "My network",
            MINE_ORIGIN,
            True,
        )
        for r in rows
    ]


# The current Sightings of enabled allowlist Sources. Built once from the store.sightings
# fragments; it takes no parameters.
_BUILTIN_ENTRIES = f"""
    SELECT i.value, i.kind, src.id, src.name FROM sightings sg
    {sightings.JOIN_SOURCES}
    JOIN indicators i ON i.id = sg.indicator_id
    WHERE src.role = 'allowlist' AND src.enabled = 1 AND {sightings.CURRENT}
    ORDER BY i.value
"""  # noqa: S608 (only module constants are interpolated)


def builtin_entries(conn: sqlite3.Connection) -> list[AllowlistEntry]:
    rows = conn.execute(_BUILTIN_ENTRIES)
    return [
        AllowlistEntry(r["value"], r["kind"], f"Built-in Allowlist: {r['name']}", r["id"])
        for r in rows
    ]
