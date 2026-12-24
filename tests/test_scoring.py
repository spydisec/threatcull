# SPDX-License-Identifier: AGPL-3.0-only
import json
import sqlite3
from datetime import datetime, timedelta

import pytest

from tests.factories import all_scored, apply_listing, make_entry
from threatcull.indicators import Indicator
from threatcull.lookup import lookup
from threatcull.policy.scoring import (
    HAS_ANY_CATEGORY,
    INDICATOR_COLUMNS,
    NOT_EXCLUDED,
    create_scored_table,
    decode_categories,
    decode_source_ids,
    drop_scored_table,
    encode_categories,
    scored_indicators,
    tier_for,
)
from threatcull.store.settings import Settings
from threatcull.store.source_pairs import load_groups
from threatcull.store.sources import set_enabled, sync_catalog

IP = Indicator("1.2.3.4", "ip")
DOMAIN = Indicator("example.com", "domain")


def _seed(conn: sqlite3.Connection, now: datetime) -> None:
    sync_catalog(
        conn,
        [
            make_entry(id="a", url="https://a.example/1", default_enabled=True, category="c2"),
            make_entry(id="b1", url="https://b.example/1", family="bee", default_enabled=True),
            make_entry(id="b2", url="https://b.example/2", family="bee", default_enabled=True),
            make_entry(id="c", url="https://c.example/1", default_enabled=True),
            make_entry(
                id="d-domains", url="https://d.example/1", kind="domain", default_enabled=True
            ),
            make_entry(
                id="e-domains",
                url="https://e.example/1",
                kind="domain",
                default_enabled=True,
                category="phishing",
            ),
            make_entry(
                id="cdn",
                url="https://cdn.example/1",
                role="allowlist",
                category="infrastructure",
                business_use="unknown",
                default_enabled=True,
            ),
        ],
    )
    for source_id in ("a", "b1", "b2", "c", "cdn"):
        apply_listing(conn, source_id, {IP}, now=now, etag=None, last_modified=None)
    for source_id in ("d-domains", "e-domains"):
        apply_listing(conn, source_id, {DOMAIN}, now=now, etag=None, last_modified=None)


def _by_value(
    conn: sqlite3.Connection, now: datetime, settings: Settings | None = None
) -> dict[str, int]:
    scored = all_scored(conn, now=now, settings=settings or Settings())
    return {s.value: s.score for s in scored}


def test_score_counts_distinct_families_not_sources(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _seed(conn, now)
    scored = all_scored(conn, now=now, settings=Settings())
    (ip,) = [s for s in scored if s.kind == "ip"]
    assert ip.score == 3  # a, bee (b1+b2), c; the allowlist Source never scores
    assert ip.tier == "high"
    assert ip.source_ids == ("a", "b1", "b2", "c")
    assert ip.categories == frozenset({"c2", "malicious"})


def test_same_domain_from_two_sources_scores_two(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    assert _by_value(conn, now)["example.com"] == 2


def test_joined_sources_count_once(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    conn.execute("INSERT INTO source_pairs VALUES ('a', 'c', 'one', 0.95)")
    assert _by_value(conn, now)["1.2.3.4"] == 2


def test_an_open_or_separate_pair_changes_nothing(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    conn.execute(
        "INSERT INTO source_pairs VALUES ('a', 'b1', NULL, 0.95), ('a', 'c', 'separate', 0.95)"
    )
    assert _by_value(conn, now)["1.2.3.4"] == 3


def test_lookup_and_compile_score_alike_when_joined(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _seed(conn, now)
    conn.execute("INSERT INTO source_pairs VALUES ('a', 'c', 'one', 0.95)")
    result = lookup(conn, "1.2.3.4", now=now)
    assert result is not None
    assert result.score == _by_value(conn, now)["1.2.3.4"]


def test_a_chain_holds_while_its_middle_source_is_stale(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _seed(conn, now)
    conn.execute("INSERT INTO source_pairs VALUES ('a', 'b1', 'one', 0.95), ('b1', 'c', 'one', 1)")
    later = now + timedelta(hours=73)
    for source_id in ("a", "c"):
        apply_listing(conn, source_id, {IP}, now=later)
    (ip,) = all_scored(conn, now=later, settings=Settings())
    assert (ip.score, ip.source_ids) == (1, ("a", "c"))


def test_disabled_sources_do_not_count(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    set_enabled(conn, "a", False)
    assert _by_value(conn, now)["1.2.3.4"] == 2


def test_stale_sources_do_not_count(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    assert _by_value(conn, now + timedelta(hours=73)) == {}


def test_sightings_outside_active_window_do_not_count(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _seed(conn, now)
    apply_listing(
        conn,
        "c",
        {Indicator("5.6.7.8", "ip")},
        now=now + timedelta(days=8),
        etag=None,
        last_modified=None,
    )
    later = now + timedelta(days=8)
    settings = Settings(stale_after_hours=24 * 30)
    assert _by_value(conn, later, settings) == {"5.6.7.8": 1}


def test_value_filter(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    (only,) = scored_indicators(
        conn, now=now, settings=Settings(), groups=load_groups(conn), value="example.com"
    )
    assert only.value == "example.com"


@pytest.mark.parametrize(
    ("score", "tier"), [(0, None), (1, "low"), (2, "medium"), (3, "high"), (9, "high")]
)
def test_tier_for(score: int, tier: str | None) -> None:
    assert tier_for(score, Settings()) == tier


def test_scored_table_has_the_documented_columns(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    create_scored_table(conn, now=now, settings=Settings(), groups=load_groups(conn))
    try:
        columns = [row[1] for row in conn.execute("PRAGMA temp.table_info(scored)")]
        flags = {row[0] for row in conn.execute("SELECT DISTINCT allowlisted FROM scored")}
    finally:
        drop_scored_table(conn)
    assert columns == [*INDICATOR_COLUMNS.split(", "), "allowlisted"]
    assert flags == {NOT_EXCLUDED}
    assert (
        conn.execute("SELECT name FROM temp.sqlite_master WHERE name = 'scored'").fetchone() is None
    )


def test_source_ids_decode_sorted_without_repeats() -> None:
    assert decode_source_ids("b,a,c,a") == ("a", "b", "c")
    assert decode_source_ids("only") == ("only",)


def test_categories_round_trip() -> None:
    encoded = encode_categories({"phishing", "c2", "malicious"})
    assert encoded == "c2,malicious,phishing"
    assert decode_categories(encoded) == frozenset({"c2", "malicious", "phishing"})


# Checks HAS_ANY_CATEGORY against a stand-in ``scored`` row; the fragment is a module constant.
_HAS_ANY = f"""
    WITH scored(categories) AS (VALUES (:row))
    SELECT {HAS_ANY_CATEGORY} FROM scored
"""  # noqa: S608 (only module constants are interpolated)


@pytest.mark.parametrize(
    ("row", "wanted", "matches"),
    [
        ("malicious,c2", ["c2"], True),
        ("malicious,c2", ["spam", "malicious"], True),
        ("malicious", ["spam"], False),
        ("c2x", ["c2"], False),
        ("c2", ["c2x"], False),
    ],
)
def test_has_any_category_matches_whole_names(
    conn: sqlite3.Connection, row: str, wanted: list[str], matches: bool
) -> None:
    params = {"row": row, "categories": json.dumps(wanted)}
    assert bool(conn.execute(_HAS_ANY, params).fetchone()[0]) is matches
