# SPDX-License-Identifier: AGPL-3.0-only
"""Pairs of near-identical Sources: when ThreatCull asks, and what the answer does."""

import logging
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tests.factories import apply_listing, make_entry
from tests.test_compiling import _setup
from threatcull import compiling
from threatcull.catalog import CatalogEntry
from threatcull.compiling import compile_outputs
from threatcull.indicators import Indicator
from threatcull.store.errors import NotFoundError
from threatcull.store.runs import CompileStats, SourcePair, SourceShare, last_run
from threatcull.store.source_pairs import (
    PairQuestion,
    answer_pair,
    joined_pairs,
    list_pairs,
    load_groups,
    refresh_questions,
)
from threatcull.store.sources import set_enabled, sync_catalog


def _entry(source_id: str, **overrides: object) -> CatalogEntry:
    return make_entry(
        id=source_id, url=f"https://{source_id}.example/1", default_enabled=True, **overrides
    )


@pytest.fixture
def abc(conn: sqlite3.Connection) -> sqlite3.Connection:
    """Three enabled IP blocklists a, b and c, a domain list and an allowlist."""
    sync_catalog(
        conn,
        [
            _entry("a"),
            _entry("b"),
            _entry("c"),
            _entry("dom", kind="domain"),
            _entry("vendor", role="allowlist"),
        ],
    )
    return conn


def _stats(
    overlaps: dict[tuple[str, str], float],
    *,
    entries: int = 100,
    sources: tuple[str, ...] = ("a", "b", "c"),
) -> CompileStats:
    """Compile Stats where every Source lists ``entries`` Indicators."""
    return CompileStats(
        listed=0,
        unique=0,
        rejected=0,
        allowlisted=0,
        home=0,
        sources={sid: SourceShare(entries, 0) for sid in sources},
        pairs=tuple(
            SourcePair(a, b, round(overlap * entries), overlap)
            for (a, b), overlap in overlaps.items()
        ),
    )


def _ask(conn: sqlite3.Connection, a: str = "a", b: str = "b") -> None:
    refresh_questions(conn, _stats({(a, b): 0.95}))
    assert PairQuestion(a, b, None, 0.95) in list_pairs(conn)


def _rows(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) FROM source_pairs").fetchone()[0])


def test_ninety_percent_opens_a_question(abc: sqlite3.Connection) -> None:
    refresh_questions(abc, _stats({("a", "b"): 0.90, ("a", "c"): 0.89}))
    assert list_pairs(abc) == [PairQuestion("a", "b", None, 0.90)]


def test_a_list_under_100_entries_never_asks(abc: sqlite3.Connection) -> None:
    refresh_questions(abc, _stats({("a", "b"): 1.0}, entries=99))
    assert list_pairs(abc) == []


def test_the_smaller_list_decides_the_minimum_size(abc: sqlite3.Connection) -> None:
    stats = _stats({("a", "b"): 1.0})
    stats.sources["a"] = SourceShare(5000, 0)
    stats.sources["b"] = SourceShare(99, 0)
    refresh_questions(abc, stats)
    assert list_pairs(abc) == []


def test_an_open_question_stays_until_the_overlap_is_below_80(abc: sqlite3.Connection) -> None:
    _ask(abc)
    refresh_questions(abc, _stats({("a", "b"): 0.85}))
    assert list_pairs(abc) == [PairQuestion("a", "b", None, 0.85)]
    refresh_questions(abc, _stats({("a", "b"): 0.80}))
    assert list_pairs(abc) == [PairQuestion("a", "b", None, 0.80)]
    refresh_questions(abc, _stats({("a", "b"): 0.79}))
    assert _rows(abc) == 0


def test_a_pair_that_shares_nothing_any_more_closes(abc: sqlite3.Connection) -> None:
    _ask(abc)
    refresh_questions(abc, _stats({}))
    assert _rows(abc) == 0


@pytest.mark.parametrize("disabled", ["a", "b"])
def test_disabling_either_source_closes_the_question(
    abc: sqlite3.Connection, disabled: str
) -> None:
    _ask(abc)
    set_enabled(abc, disabled, False)
    assert list_pairs(abc) == []  # hidden at once, before the next Compile
    refresh_questions(abc, _stats({}, sources=("c",)))
    assert _rows(abc) == 0


def test_a_stale_source_leaves_the_question_open(abc: sqlite3.Connection) -> None:
    _ask(abc)
    refresh_questions(abc, _stats({}, sources=("a", "c")))
    assert list_pairs(abc) == [PairQuestion("a", "b", None, 0.95)]


def test_a_pair_in_one_group_is_never_asked(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [_entry("a", family="f"), _entry("b", family="f"), _entry("c")])
    refresh_questions(conn, _stats({("a", "b"): 1.0}))
    assert list_pairs(conn) == []


def test_sources_of_two_kinds_are_never_asked(abc: sqlite3.Connection) -> None:
    refresh_questions(abc, _stats({("a", "dom"): 1.0}, sources=("a", "dom")))
    assert list_pairs(abc) == []


def test_joining_through_a_third_source_closes_the_question(abc: sqlite3.Connection) -> None:
    _ask(abc, "a", "c")
    answer_pair(abc, "a", "b", "one")
    answer_pair(abc, "b", "c", "one")
    assert [(p.a, p.b) for p in list_pairs(abc)] == [("a", "b"), ("b", "c")]
    refresh_questions(abc, _stats({("a", "c"): 0.95}))
    assert _rows(abc) == 2


@pytest.mark.parametrize("answer", ["one", "separate"])
def test_an_answer_survives_any_overlap_and_a_catalog_update(
    abc: sqlite3.Connection, answer: str
) -> None:
    _ask(abc)
    answer_pair(abc, "b", "a", answer)  # type: ignore[arg-type]
    expected = [PairQuestion("a", "b", answer, 0.95)]  # type: ignore[arg-type]
    for stats in (_stats({}), _stats({("a", "b"): 1.0}), _stats({}, sources=())):
        refresh_questions(abc, stats)
        assert list_pairs(abc) == expected
    sync_catalog(abc, [_entry("a"), _entry("c")])  # drops b, which disables it
    refresh_questions(abc, _stats({}))
    assert list_pairs(abc) == expected


def test_an_answer_can_be_changed(abc: sqlite3.Connection) -> None:
    answer_pair(abc, "a", "b", "one")
    assert joined_pairs(abc) == [("a", "b")]
    answer_pair(abc, "a", "b", "separate")
    assert joined_pairs(abc) == []
    assert _rows(abc) == 1


def test_a_chain_joins_a_pair_once_kept_separate(abc: sqlite3.Connection) -> None:
    answer_pair(abc, "a", "c", "separate")
    answer_pair(abc, "a", "b", "one")
    answer_pair(abc, "b", "c", "one")
    groups = load_groups(abc)
    assert groups["a"] == groups["c"]


@pytest.mark.parametrize(
    ("a", "b", "error"),
    [
        ("a", "missing", NotFoundError),
        ("a", "a", ValueError),
        ("a", "dom", ValueError),
        ("a", "vendor", ValueError),
    ],
)
def test_an_unusable_pair_is_refused(
    abc: sqlite3.Connection, a: str, b: str, error: type[Exception]
) -> None:
    with pytest.raises(error):
        answer_pair(abc, a, b, "one")
    with pytest.raises(error):
        answer_pair(abc, b, a, "separate")
    assert _rows(abc) == 0


def _identical(conn: sqlite3.Connection, now: datetime) -> None:
    """Sources a and b both list the same 100 IPs."""
    _setup(conn, now)
    for source_id in ("a", "b"):
        apply_listing(
            conn, source_id, {Indicator(f"45.9.21.{n}", "ip") for n in range(100)}, now=now
        )


def test_identical_lists_give_one_question_at_100_percent(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    _identical(conn, now)
    compile_outputs(conn, tmp_path, now=now)
    compile_outputs(conn, tmp_path, now=now)
    assert list_pairs(conn) == [PairQuestion("a", "b", None, 1.0)]


def test_a_blocked_compile_asks_too(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    _identical(conn, now)
    compile_outputs(conn, tmp_path, now=now)
    conn.execute("DELETE FROM source_pairs")
    conn.execute("UPDATE outputs SET last_count = 100000")
    assert compile_outputs(conn, tmp_path, now=now + timedelta(minutes=1)).status == "blocked"
    assert len(list_pairs(conn)) == 1


def test_a_failure_to_save_questions_leaves_the_compile_ok(
    conn: sqlite3.Connection,
    now: datetime,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def fail(*_: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(compiling, "refresh_questions", fail)
    _setup(conn, now)
    with caplog.at_level(logging.ERROR):
        report = compile_outputs(conn, tmp_path, now=now)
    assert report.status == "ok"
    run = last_run(conn, "compile")
    assert run is not None
    assert run.status == "ok"
    assert "database is locked" in caplog.text
