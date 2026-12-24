# SPDX-License-Identifier: AGPL-3.0-only
"""Output selection: ``outputs.stream.select`` and ``qualifying_outputs`` share one rule."""

import sqlite3

import pytest

from threatcull.outputs.stream import qualifying_outputs, select
from threatcull.policy.scoring import ScoredIndicator, encode_categories
from threatcull.store.outputs import OutputSpec
from threatcull.store.settings import Settings
from threatcull.tiers import Tier


def _s(
    value: str,
    score: int,
    tier: str,
    *,
    kind: str = "ip",
    cats: str = "malicious",
    last_seen: str = "2026-09-24T00:00:00+00:00",
) -> ScoredIndicator:
    return ScoredIndicator(
        value,
        kind,  # type: ignore[arg-type]
        score,
        tier,  # type: ignore[arg-type]
        ("x",),
        frozenset(cats.split(",")),
        "2026-09-01T00:00:00+00:00",
        last_seen,
    )


ITEMS = [
    _s("1.1.1.1", 1, "low"),
    _s("2.2.2.2", 3, "high", last_seen="2026-09-20T00:00:00+00:00"),
    _s("3.3.3.3", 3, "high"),
    _s("4.4.4.0/24", 2, "medium", kind="cidr"),
    _s("5.5.5.5", 5, "high", cats="spam"),
    _s("evil.example.com", 3, "high", kind="domain"),
]
SETTINGS = Settings()


def _scored(conn: sqlite3.Connection, items: list[ScoredIndicator]) -> None:
    """A ``scored`` table holding ``items``, as a Compile would build it."""
    conn.execute(
        "CREATE TEMP TABLE scored (value, kind, score, source_ids, categories, "
        "first_seen, last_seen, allowlisted)"
    )
    conn.executemany(
        "INSERT INTO scored VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        [
            (
                item.value,
                item.kind,
                item.score,
                ",".join(item.source_ids),
                encode_categories(item.categories),
                item.first_seen,
                item.last_seen,
            )
            for item in items
        ],
    )


def _values(conn: sqlite3.Connection, spec: OutputSpec) -> list[str]:
    return [item.value for item in select(conn, spec, SETTINGS)]


def test_filters_by_kind_tier_and_category_and_ranks(conn: sqlite3.Connection) -> None:
    _scored(conn, ITEMS)
    spec = OutputSpec("ip-medium", "ip", frozenset({"malicious", "c2"}), "medium", None, "plain")
    # 4.4.4.0/24 qualifies by Tier and category, but ranges never reach an Output.
    assert _values(conn, spec) == ["3.3.3.3", "2.2.2.2"]


def test_cap_keeps_the_strongest(conn: sqlite3.Connection) -> None:
    _scored(conn, ITEMS)
    spec = OutputSpec("ip-top", "ip", frozenset({"malicious"}), "low", 2, "plain")
    assert _values(conn, spec) == ["3.3.3.3", "2.2.2.2"]


def test_domain_outputs_take_domains_only(conn: sqlite3.Connection) -> None:
    _scored(conn, ITEMS)
    spec = OutputSpec("d", "domain", frozenset({"malicious"}), "low", None, "hosts")
    assert _values(conn, spec) == ["evil.example.com"]


def test_ties_are_broken_by_value_for_determinism(conn: sqlite3.Connection) -> None:
    _scored(conn, [_s("9.9.9.9", 1, "low"), _s("8.8.8.8", 1, "low")])
    spec = OutputSpec("t", "ip", frozenset({"malicious"}), "low", None, "plain")
    assert _values(conn, spec) == ["8.8.8.8", "9.9.9.9"]


SPECS = (
    OutputSpec("ip-low", "ip", frozenset({"malicious", "c2"}), "low", None, "plain"),
    OutputSpec("ip-medium", "ip", frozenset({"malicious"}), "medium", 1, "plain"),
    OutputSpec("ip-high-spam", "ip", frozenset({"spam"}), "high", None, "csv"),
    OutputSpec("dom", "domain", frozenset({"malicious"}), "low", None, "hosts"),
)


@pytest.mark.parametrize(
    ("item", "names"),
    [
        (ITEMS[0], ("ip-low",)),
        (ITEMS[1], ("ip-low", "ip-medium")),
        (ITEMS[3], ()),
        (ITEMS[4], ("ip-high-spam",)),
        (ITEMS[5], ("dom",)),
    ],
)
def test_qualifying_outputs_ignores_the_cap(
    conn: sqlite3.Connection, item: ScoredIndicator, names: tuple[str, ...]
) -> None:
    # 2.2.2.2 qualifies for the capped ip-medium even though 3.3.3.3 takes its one slot.
    assert qualifying_outputs(conn, item, SPECS, SETTINGS) == names


def test_qualifying_outputs_agrees_with_select(conn: sqlite3.Connection) -> None:
    _scored(conn, ITEMS)
    uncapped = [OutputSpec(s.name, s.kind, s.categories, s.min_tier, None, s.format) for s in SPECS]
    for item in ITEMS:
        selected_by = tuple(spec.name for spec in uncapped if item.value in _values(conn, spec))
        assert qualifying_outputs(conn, item, uncapped, SETTINGS) == selected_by, item.value


@pytest.mark.parametrize(
    ("tier", "min_lists", "scores"),
    [
        ("medium", 5, [5]),
        ("high", 2, [5, 3]),
        ("medium", None, [5, 3, 2]),
        ("low", 3, [5, 3]),
    ],
)
def test_min_lists_applies_together_with_the_tier(
    conn: sqlite3.Connection, tier: Tier, min_lists: int | None, scores: list[int]
) -> None:
    items = [_s("2.2.2.2", 2, "medium"), _s("3.3.3.3", 3, "high"), _s("5.5.5.5", 5, "high")]
    _scored(conn, items)
    spec = OutputSpec("o", "ip", frozenset({"malicious"}), tier, None, "plain", min_lists=min_lists)
    assert [item.score for item in select(conn, spec, SETTINGS)] == scores
    for item in items:
        expected = ("o",) if item.score in scores else ()
        assert qualifying_outputs(conn, item, [spec], SETTINGS) == expected
