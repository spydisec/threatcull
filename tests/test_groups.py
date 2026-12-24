# SPDX-License-Identifier: AGPL-3.0-only
import sqlite3

from tests.factories import make_entry
from threatcull.catalog import SourceRole
from threatcull.indicators import SourceKind
from threatcull.policy.groups import counting_lists, source_groups
from threatcull.store.source_pairs import joined_pairs, load_groups
from threatcull.store.sources import Source, sync_catalog


def src(
    source_id: str,
    family: str | None = None,
    kind: SourceKind = "ip",
    role: SourceRole = "blocklist",
    enabled: bool = True,
    *,
    last_success_at: str | None = "2026-01-01T00:00:00+00:00",
) -> Source:
    return Source(
        id=source_id,
        name=source_id,
        family=family or source_id,
        url=f"https://{source_id}.example/list.txt",
        format="plain",
        kind=kind,
        role=role,
        category="malicious",
        refresh_minutes=60,
        csv_column=0,
        json_keys=(),
        custom=False,
        enabled=enabled,
        disabled_reason=None,
        etag=None,
        last_modified=None,
        last_success_at=last_success_at,
        last_attempt_at=None,
        last_error=None,
        last_changed_at=None,
    )


def test_a_family_is_one_group() -> None:
    groups = source_groups([src("a", "f"), src("b", "f"), src("c")], [])
    assert groups == {"a": "a", "b": "a", "c": "c"}


def test_the_label_is_the_smallest_id_whatever_the_order() -> None:
    groups = source_groups([src("c"), src("b"), src("a")], [("b", "c"), ("a", "c")])
    assert groups == {"a": "a", "b": "a", "c": "a"}


def test_answers_chain() -> None:
    groups = source_groups([src("a"), src("b"), src("c")], [("a", "b"), ("b", "c")])
    assert set(groups.values()) == {"a"}


def test_a_family_and_an_answer_chain() -> None:
    groups = source_groups([src("a", "f"), src("b", "f"), src("c")], [("b", "c")])
    assert set(groups.values()) == {"a"}


def test_a_disabled_source_still_links() -> None:
    groups = source_groups([src("a"), src("b", enabled=False), src("c")], [("a", "b"), ("b", "c")])
    assert groups["a"] == groups["c"]


def test_ip_answers_never_join_domain_lists() -> None:
    sources = [
        src("a-ip", "a"),
        src("a-dom", "a", kind="domain"),
        src("b-ip", "b"),
        src("b-dom", "b", kind="domain"),
    ]
    groups = source_groups(sources, [("a-ip", "b-ip")])
    assert groups["a-ip"] == groups["b-ip"]
    assert groups["a-dom"] != groups["b-dom"]


def test_unknown_mixed_kind_and_allowlist_pairs_are_ignored() -> None:
    sources = [src("a"), src("d", kind="domain"), src("w", role="allowlist")]
    assert source_groups(sources, [("a", "gone"), ("a", "d"), ("a", "w")]) == {"a": "a", "d": "d"}


def test_load_groups_uses_only_pairs_answered_one(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [make_entry(id=i, url=f"https://{i}.example/1") for i in "abcd"])
    conn.execute(
        "INSERT INTO source_pairs VALUES "
        "('a', 'b', 'one', NULL), ('b', 'c', 'separate', 0.95), ('c', 'd', NULL, 0.95)"
    )
    assert joined_pairs(conn) == [("a", "b")]
    assert load_groups(conn) == {"a": "a", "b": "a", "c": "c", "d": "d"}


def test_counting_lists_counts_groups_that_can_add_to_a_score() -> None:
    sources = [
        src("a", "f"),
        src("b", "f"),
        src("c"),
        src("off", enabled=False),
        src("old"),
        src("never", last_success_at=None),
        src("allow", role="allowlist"),
        src("d", kind="domain"),
    ]
    groups = source_groups(sources, [])
    assert counting_lists("ip", sources, groups, stale=["old"]) == 2
    assert counting_lists("ip", sources, groups, stale=[]) == 3
    assert counting_lists("domain", sources, groups, stale=[]) == 1
    # A group counts while one of its Sources is fresh.
    assert counting_lists("ip", sources, groups, stale=["a", "old"]) == 2
    joined = source_groups(sources, [("a", "c")])
    assert counting_lists("ip", sources, joined, stale=["old"]) == 1
