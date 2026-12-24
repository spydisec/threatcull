# SPDX-License-Identifier: AGPL-3.0-only
import sqlite3
from datetime import datetime, timedelta

import pytest

from tests.factories import apply_listing, make_entry
from threatcull.clock import epoch, ts
from threatcull.indicators import Indicator
from threatcull.store.sightings import (
    apply_fetched,
    prune,
    record_fetch_failure,
    record_not_modified,
    stage_fetched,
)
from threatcull.store.sources import get_source, set_enabled, sync_catalog

A = Indicator("1.2.3.4", "ip")
B = Indicator("5.6.7.8", "ip")
C = Indicator("9.9.9.0/24", "cidr")


@pytest.fixture(autouse=True)
def _source(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [make_entry(id="src", default_enabled=True)])


def _current(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT i.value FROM sightings s JOIN indicators i ON i.id = s.indicator_id "
        "WHERE s.source_num = (SELECT num FROM sources WHERE id = 'src') AND s.last_seen IS NULL"
    )
    return {r[0] for r in rows}


def test_first_fetch_adds_everything(conn: sqlite3.Connection, now: datetime) -> None:
    result = apply_listing(conn, "src", {A, B}, now=now, etag='"1"', last_modified=None)
    assert result == (2, 0)
    assert _current(conn) == {"1.2.3.4", "5.6.7.8"}
    source = get_source(conn, "src")
    assert (source.etag, source.last_success_at, source.last_error) == ('"1"', ts(now), None)


def test_later_fetch_marks_missing_indicators_not_current(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A, B}, now=now, etag=None, last_modified=None)
    later = now + timedelta(hours=1)
    result1 = apply_listing(conn, "src", {B, C}, now=later, etag=None, last_modified=None)
    assert result1 == (1, 1)
    assert _current(conn) == {"5.6.7.8", "9.9.9.0/24"}
    result2 = apply_listing(conn, "src", {A, B, C}, now=later, etag=None, last_modified=None)
    assert result2 == (1, 0)


def _sightings(conn: sqlite3.Connection) -> list[tuple[str, int, int | None]]:
    rows = conn.execute(
        "SELECT i.value, s.first_seen, s.last_seen FROM sightings s "
        "JOIN indicators i ON i.id = s.indicator_id ORDER BY i.value"
    )
    return [tuple(row) for row in rows]


def test_a_listed_sighting_keeps_first_seen_and_is_not_rewritten(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A}, now=now, etag=None, last_modified=None)
    later = now + timedelta(days=1)
    apply_listing(conn, "src", {A}, now=later, etag=None, last_modified=None)
    # Still listed: last_seen stays NULL, and the Source's last success is its last-seen time.
    assert _sightings(conn) == [("1.2.3.4", epoch(now), None)]
    assert get_source(conn, "src").last_success_at == ts(later)


def test_not_modified_moves_the_source_and_writes_no_sighting(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A}, now=now, etag=None, last_modified=None)
    later = now + timedelta(hours=2)
    before = conn.total_changes
    record_not_modified(conn, "src", now=later)
    assert conn.total_changes - before == 1  # the one row in sources
    assert _sightings(conn) == [("1.2.3.4", epoch(now), None)]
    assert get_source(conn, "src").last_success_at == ts(later)


def test_an_indicator_that_leaves_was_last_seen_at_the_previous_fetch(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A, B}, now=now, etag=None, last_modified=None)
    later = now + timedelta(hours=6)
    apply_listing(conn, "src", {B}, now=later, etag=None, last_modified=None)
    assert _sightings(conn) == [("1.2.3.4", epoch(now), epoch(now)), ("5.6.7.8", epoch(now), None)]


def test_an_indicator_that_returns_keeps_its_first_seen(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A}, now=now, etag=None, last_modified=None)
    apply_listing(conn, "src", {B}, now=now + timedelta(hours=1), etag=None, last_modified=None)
    back = now + timedelta(hours=2)
    assert apply_listing(conn, "src", {A, B}, now=back, etag=None, last_modified=None) == (
        1,
        0,
    )
    assert _sightings(conn)[0] == ("1.2.3.4", epoch(now), None)


def test_prune_removes_the_sightings_of_a_source_that_stopped_fetching(
    conn: sqlite3.Connection, now: datetime
) -> None:
    sync_catalog(
        conn,
        [make_entry(id="src", default_enabled=True), make_entry(id="quiet", default_enabled=True)],
    )
    old = now - timedelta(days=40)
    apply_listing(conn, "quiet", {A}, now=old, etag=None, last_modified=None)
    apply_listing(conn, "src", {B}, now=now, etag=None, last_modified=None)
    # "quiet" still lists A, but its last successful Fetch is older than the retention.
    assert prune(conn, now=now, retention_days=30) == 1
    assert [row[0] for row in _sightings(conn)] == ["5.6.7.8"]
    assert {r[0] for r in conn.execute("SELECT value FROM indicators")} == {"5.6.7.8"}


@pytest.mark.parametrize(("enabled", "deleted"), [(True, 0), (False, 1)])
def test_prune_keeps_an_allowlist_that_is_in_use(
    conn: sqlite3.Connection, now: datetime, enabled: bool, deleted: int
) -> None:
    allowlist = make_entry(
        id="safe", role="allowlist", category="infrastructure", default_enabled=True
    )
    sync_catalog(conn, [allowlist])
    apply_listing(conn, "safe", {A, B}, now=now - timedelta(days=50))
    # B left the list 40 days ago, in the last Fetch that worked.
    apply_listing(conn, "safe", {A}, now=now - timedelta(days=40))
    record_fetch_failure(conn, "safe", "HTTP 500", now=now)
    set_enabled(conn, "safe", enabled)

    assert prune(conn, now=now, retention_days=30) == 1 + deleted
    kept = {row[0] for row in conn.execute("SELECT value FROM indicators")}
    assert kept == ({"1.2.3.4"} if enabled else set())


def test_failure_keeps_sightings_and_records_error(conn: sqlite3.Connection, now: datetime) -> None:
    apply_listing(conn, "src", {A}, now=now, etag=None, last_modified=None)
    record_fetch_failure(conn, "src", "HTTP 500", now=now + timedelta(hours=1))
    source = get_source(conn, "src")
    assert (source.last_error, source.last_success_at) == ("HTTP 500", ts(now))
    assert source.last_attempt_at == ts(now + timedelta(hours=1))
    assert _current(conn) == {"1.2.3.4"}


def test_prune_removes_old_sightings_and_orphan_indicators(
    conn: sqlite3.Connection, now: datetime
) -> None:
    old = now - timedelta(days=40)
    apply_listing(conn, "src", {A}, now=old, etag=None, last_modified=None)
    apply_listing(conn, "src", {B}, now=now, etag=None, last_modified=None)
    assert prune(conn, now=now, retention_days=30) == 1
    assert {r[0] for r in conn.execute("SELECT value FROM indicators")} == {"5.6.7.8"}


def test_staging_counts_distinct_and_leaves_sightings_alone(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A}, now=now, etag=None, last_modified=None)
    assert stage_fetched(conn, (ind for ind in (B, B, C))) == 2
    assert _current(conn) == {"1.2.3.4"}
    later = now + timedelta(hours=1)
    assert apply_fetched(conn, "src", now=later, etag=None, last_modified=None) == (2, 1)
    assert _current(conn) == {"5.6.7.8", "9.9.9.0/24"}


def test_staging_accepts_any_iterable(conn: sqlite3.Connection, now: datetime) -> None:
    result = apply_listing(conn, "src", iter([A, A, B]), now=now, etag=None, last_modified=None)
    assert result == (2, 0)


def _changed(conn: sqlite3.Connection) -> str | None:
    return get_source(conn, "src").last_changed_at


def test_a_fetch_that_adds_sets_last_changed_at(conn: sqlite3.Connection, now: datetime) -> None:
    apply_listing(conn, "src", {A}, now=now, etag=None, last_modified=None)
    assert _changed(conn) == ts(now)


def test_a_fetch_that_only_removes_sets_last_changed_at(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A, B}, now=now, etag=None, last_modified=None)
    later = now + timedelta(days=3)
    apply_listing(conn, "src", {A}, now=later, etag=None, last_modified=None)
    assert _changed(conn) == ts(later)


def test_a_fetch_with_the_same_indicators_keeps_last_changed_at(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A, B}, now=now, etag=None, last_modified=None)
    apply_listing(
        conn, "src", [B, A, A], now=now + timedelta(days=3), etag=None, last_modified=None
    )
    assert _changed(conn) == ts(now)


def test_re_adding_a_removed_indicator_sets_last_changed_at(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_listing(conn, "src", {A, B}, now=now, etag=None, last_modified=None)
    apply_listing(conn, "src", {A}, now=now + timedelta(days=1), etag=None, last_modified=None)
    back = now + timedelta(days=2)
    apply_listing(conn, "src", {A, B}, now=back, etag=None, last_modified=None)
    assert _changed(conn) == ts(back)


def test_not_modified_keeps_last_changed_at(conn: sqlite3.Connection, now: datetime) -> None:
    apply_listing(conn, "src", {A}, now=now, etag='"1"', last_modified=None)
    record_not_modified(conn, "src", now=now + timedelta(days=3))
    assert _changed(conn) == ts(now)
