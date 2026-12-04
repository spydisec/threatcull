# SPDX-License-Identifier: AGPL-3.0-only
"""The SQL fragments and counts store.sightings offers for queries outside it."""

import sqlite3
from datetime import datetime, timedelta

import pytest

from tests.factories import make_entry
from threatcull.clock import ts
from threatcull.indicators import Indicator
from threatcull.store import sightings
from threatcull.store.sightings import count_all, current_count, record_fetch_success
from threatcull.store.sources import sync_catalog

A = Indicator("1.2.3.4", "ip")
B = Indicator("5.6.7.8", "ip")


@pytest.fixture(autouse=True)
def _sources(conn: sqlite3.Connection) -> None:
    sync_catalog(
        conn,
        [make_entry(id="one", default_enabled=True), make_entry(id="two", default_enabled=True)],
    )


def _fetch(conn: sqlite3.Connection, source_id: str, found: set[Indicator], at: datetime) -> None:
    record_fetch_success(conn, source_id, found, now=at, etag=None, last_modified=None)


def _rows(
    conn: sqlite3.Connection, columns: str, where: str = "1"
) -> dict[str, tuple[object, ...]]:
    rows = conn.execute(
        f"SELECT i.value, src.id, {columns} FROM sightings sg {sightings.JOIN_SOURCES} "  # noqa: S608
        f"JOIN indicators i ON i.id = sg.indicator_id WHERE {where}"
    )
    return {f"{r[0]}@{r[1]}": tuple(r[2:]) for r in rows}


def test_current_count_counts_only_what_the_source_still_lists(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _fetch(conn, "one", {A, B}, now)
    _fetch(conn, "one", {B}, now + timedelta(hours=1))
    _fetch(conn, "two", {A, B}, now)
    assert current_count(conn, "one") == 1
    assert current_count(conn, "two") == 2


def test_current_count_is_zero_for_unknown_or_unfetched_source(conn: sqlite3.Connection) -> None:
    assert current_count(conn, "one") == 0
    assert current_count(conn, "missing") == 0


def test_count_all_includes_past_sightings(conn: sqlite3.Connection, now: datetime) -> None:
    assert count_all(conn) == 0
    _fetch(conn, "one", {A, B}, now)
    _fetch(conn, "one", {B}, now + timedelta(hours=1))
    _fetch(conn, "two", {A}, now)
    assert count_all(conn) == 3


def test_current_selects_sightings_the_source_still_lists(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _fetch(conn, "one", {A, B}, now)
    _fetch(conn, "one", {B}, now + timedelta(hours=1))
    assert set(_rows(conn, "1", sightings.CURRENT)) == {"5.6.7.8@one"}
    assert _rows(conn, sightings.CURRENT) == {"1.2.3.4@one": (0,), "5.6.7.8@one": (1,)}


def test_times_come_out_as_iso_text(conn: sqlite3.Connection, now: datetime) -> None:
    later = now + timedelta(hours=1)
    latest = now + timedelta(hours=2)
    _fetch(conn, "one", {A, B}, now)
    _fetch(conn, "one", {B}, later)
    _fetch(conn, "one", {B}, latest)
    rows = _rows(conn, f"{sightings.FIRST_SEEN}, {sightings.LAST_SEEN}")
    # A left the list at the second Fetch, so it was last seen at the first one.
    assert rows["1.2.3.4@one"] == (ts(now), ts(now))
    # B is current: last seen at the Source's last successful Fetch.
    assert rows["5.6.7.8@one"] == (ts(now), ts(latest))


def test_current_last_seen_is_the_source_last_success(
    conn: sqlite3.Connection, now: datetime
) -> None:
    later = now + timedelta(hours=3)
    _fetch(conn, "one", {A}, now)
    _fetch(conn, "two", {A}, later)
    rows = _rows(conn, sightings.CURRENT_LAST_SEEN, sightings.CURRENT)
    assert rows == {"1.2.3.4@one": (ts(now),), "1.2.3.4@two": (ts(later),)}


def test_earliest_first_seen_aggregates_over_sources(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _fetch(conn, "two", {A}, now + timedelta(days=1))
    _fetch(conn, "one", {A}, now)
    row = conn.execute(
        f"SELECT {sightings.EARLIEST_FIRST_SEEN} FROM sightings sg"  # noqa: S608
    ).fetchone()
    assert row[0] == ts(now)


def test_as_text_keeps_null(conn: sqlite3.Connection) -> None:
    assert conn.execute(f"SELECT {sightings.as_text('NULL')}").fetchone()[0] is None
    assert conn.execute(f"SELECT {sightings.as_text('0')}").fetchone()[0] == (
        "1970-01-01T00:00:00+00:00"
    )
