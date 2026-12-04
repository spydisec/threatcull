# SPDX-License-Identifier: AGPL-3.0-only
import json
import sqlite3
from datetime import datetime, timedelta

import pytest

from threatcull.clock import ts
from threatcull.store import runs
from threatcull.store.runs import (
    CompileCounts,
    CompileStats,
    FetchCounts,
    RunType,
    SourceShare,
    fail_interrupted_runs,
    fail_unfinished_runs,
    finish_run,
    last_run,
    latest_run_id,
    newest_invalid_counts,
    recent_runs,
    recorded_run,
    start_run,
)


def test_fetch_counts_round_trip_through_the_counts_column(
    conn: sqlite3.Connection, now: datetime
) -> None:
    run_id = start_run(conn, "fetch", now=now, source_id="a")
    counts = FetchCounts(parsed=12, valid=10, invalid=2, added=4, removed=1)
    finish_run(conn, run_id, "ok", now=now, counts=counts)
    (run,) = recent_runs(conn)
    assert run.counts_json() == {"parsed": 12, "valid": 10, "invalid": 2, "added": 4, "removed": 1}
    assert run.fetch_counts == counts


def test_compile_counts_keep_home_hits_apart_from_the_outputs(
    conn: sqlite3.Connection, now: datetime
) -> None:
    run_id = start_run(conn, "compile", now=now)
    counts = CompileCounts(outputs={"ip-high": 5, "domains": 7}, home_hits=2)
    finish_run(conn, run_id, "ok", now=now, counts=counts)
    (run,) = recent_runs(conn)
    assert run.counts_json() == {"ip-high": 5, "domains": 7, "home_hits": 2}
    assert run.compile_counts == counts


def test_compile_counts_store_no_home_hits_key_when_there_are_none(
    conn: sqlite3.Connection, now: datetime
) -> None:
    run_id = start_run(conn, "compile", now=now)
    finish_run(conn, run_id, "ok", now=now, counts=CompileCounts(outputs={"ip-high": 5}))
    (run,) = recent_runs(conn)
    assert run.counts_json() == {"ip-high": 5}
    assert json.loads(conn.execute("SELECT counts FROM runs").fetchone()[0]) == {"ip-high": 5}
    assert run.compile_counts.home_hits == 0


def test_counts_json_shows_the_stored_keys_in_the_stored_order(
    conn: sqlite3.Connection, now: datetime
) -> None:
    cases: tuple[tuple[RunType, FetchCounts | CompileCounts], ...] = (
        ("fetch", FetchCounts(parsed=3, valid=2, invalid=1, added=2)),
        ("compile", CompileCounts(outputs={"b": 1, "a": 2}, home_hits=4)),
    )
    for run_type, counts in cases:
        run_id = start_run(conn, run_type, now=now, source_id="s" if run_type == "fetch" else None)
        finish_run(conn, run_id, "ok", now=now, counts=counts)
        stored = conn.execute("SELECT counts FROM runs WHERE id = ?", (run_id,)).fetchone()[0]
        (run,) = [r for r in recent_runs(conn) if r.id == run_id]
        assert json.dumps(run.counts_json()) == stored


def test_a_run_without_counts_reads_as_zero(conn: sqlite3.Connection, now: datetime) -> None:
    run_id = start_run(conn, "fetch", now=now, source_id="a")
    finish_run(conn, run_id, "not_modified", now=now)
    (run,) = recent_runs(conn)
    assert run.counts_json() == {}
    assert run.fetch_counts == FetchCounts()
    assert run.compile_counts == CompileCounts()


def test_newest_invalid_counts_skip_fetches_that_did_not_count_lines(
    conn: sqlite3.Connection, now: datetime
) -> None:
    def fetch(source_id: str, at: datetime, counts: FetchCounts | None) -> None:
        run_id = start_run(conn, "fetch", now=at, source_id=source_id)
        finish_run(conn, run_id, "ok", now=at, counts=counts)

    fetch("a", now, FetchCounts(invalid=5))
    fetch("a", now + timedelta(minutes=1), FetchCounts(invalid=3))
    fetch("b", now, FetchCounts(invalid=1))
    # A newer ok Fetch of b from before invalid lines were counted: no ``invalid`` key.
    fetch("b", now + timedelta(minutes=1), None)
    failed = start_run(conn, "fetch", now=now + timedelta(minutes=2), source_id="a")
    finish_run(conn, failed, "failed", now=now + timedelta(minutes=2), error="boom")
    assert newest_invalid_counts(conn) == {"a": 3, "b": 1}


def test_newest_invalid_counts_leave_out_sources_that_never_counted_lines(
    conn: sqlite3.Connection, now: datetime
) -> None:
    for source_id, counts in (("a", None), ("b", FetchCounts(invalid=2))):
        run_id = start_run(conn, "fetch", now=now, source_id=source_id)
        finish_run(conn, run_id, "ok", now=now, counts=counts)
    # Two Fetches of b at the same time: the later id wins.
    run_id = start_run(conn, "fetch", now=now, source_id="b")
    finish_run(conn, run_id, "ok", now=now, counts=FetchCounts(invalid=7))
    compile_id = start_run(conn, "compile", now=now)
    finish_run(conn, compile_id, "ok", now=now)
    assert newest_invalid_counts(conn) == {"b": 7}


def test_run_lifecycle(conn: sqlite3.Connection, now: datetime) -> None:
    run_id = start_run(conn, "compile", now=now)
    later = now + timedelta(seconds=5)
    finish_run(
        conn,
        run_id,
        "blocked",
        now=later,
        counts=CompileCounts(outputs={"ip-high": 10}),
        error="shrink",
    )
    (run,) = recent_runs(conn)
    assert (run.type, run.status, run.counts_json(), run.error) == (
        "compile",
        "blocked",
        {"ip-high": 10},
        "shrink",
    )
    assert (run.started_at, run.finished_at) == (ts(now), ts(later))


def test_recent_runs_are_newest_first_and_limited(conn: sqlite3.Connection, now: datetime) -> None:
    for i in range(3):
        start_run(conn, "fetch", now=now + timedelta(minutes=i), source_id=f"s{i}")
    runs = recent_runs(conn, limit=2)
    assert [r.source_id for r in runs] == ["s2", "s1"]
    assert all(r.status == "running" for r in runs)


def test_last_run_returns_none_when_that_type_never_ran(conn: sqlite3.Connection) -> None:
    assert last_run(conn, "compile") is None


def test_last_run_finds_a_compile_behind_many_later_fetches(
    conn: sqlite3.Connection, now: datetime
) -> None:
    # Reproduces the scheduler's own cadence: many Fetch Runs interleaved
    # after a Compile must never push it out of last_run's view, unlike a
    # capped scan over recent_runs() would.
    compile_id = start_run(conn, "compile", now=now)
    finish_run(conn, compile_id, "ok", now=now, counts=CompileCounts(outputs={"ip-high": 5}))
    for i in range(150):
        later = now + timedelta(minutes=i + 1)
        fetch_id = start_run(conn, "fetch", now=later, source_id=f"s{i}")
        finish_run(conn, fetch_id, "ok", now=later)
    run = last_run(conn, "compile")
    assert run is not None
    assert (run.id, run.type, run.status) == (compile_id, "compile", "ok")


def test_last_run_ignores_other_types(conn: sqlite3.Connection, now: datetime) -> None:
    start_run(conn, "fetch", now=now, source_id="s")
    assert last_run(conn, "compile") is None


def test_fail_interrupted_runs_closes_every_running_row(
    conn: sqlite3.Connection, now: datetime
) -> None:
    done = start_run(conn, "compile", now=now)
    finish_run(conn, done, "ok", now=now)
    start_run(conn, "fetch", now=now, source_id="a")
    start_run(conn, "compile", now=now)
    later = now + timedelta(minutes=1)
    assert fail_interrupted_runs(conn, now=later) == 2
    runs = {run.id: run for run in recent_runs(conn)}
    assert runs[done].status == "ok"
    assert runs[done].error is None
    others = [run for run in runs.values() if run.id != done]
    assert {(run.status, run.error, run.finished_at) for run in others} == {
        ("failed", "interrupted by restart", ts(later))
    }


def test_latest_run_id(conn: sqlite3.Connection, now: datetime) -> None:
    assert latest_run_id(conn) == 0
    run_id = start_run(conn, "fetch", now=now, source_id="a")
    assert latest_run_id(conn) == run_id


def test_fail_unfinished_runs_only_closes_rows_started_after_the_mark(
    conn: sqlite3.Connection, now: datetime
) -> None:
    older = start_run(conn, "fetch", now=now, source_id="a")
    mark = latest_run_id(conn)
    mine = start_run(conn, "fetch", now=now, source_id="a")
    closed = fail_unfinished_runs(
        conn, "fetch", source_id="a", started_after=mark, now=now, error="boom"
    )
    assert closed == 1
    runs = {run.id: run for run in recent_runs(conn)}
    assert (runs[mine].status, runs[mine].error) == ("failed", "boom")
    assert runs[older].status == "running"


def test_finished_at_adds_the_real_elapsed_time(
    conn: sqlite3.Connection, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = iter([100.0, 142.0])
    monkeypatch.setattr(runs, "_monotonic", lambda: next(clock))
    run_id = start_run(conn, "fetch", now=now, source_id="s")
    finish_run(conn, run_id, "ok", now=now)  # the same logical now, as Fetch passes it
    (run,) = recent_runs(conn)
    assert (run.started_at, run.finished_at) == (ts(now), ts(now + timedelta(seconds=42)))


def test_finish_without_a_tracked_start_uses_now(conn: sqlite3.Connection, now: datetime) -> None:
    run_id = start_run(conn, "compile", now=now)
    runs._started.clear()  # e.g. started by another process
    finish_run(conn, run_id, "ok", now=now + timedelta(seconds=3))
    assert recent_runs(conn)[0].finished_at == ts(now + timedelta(seconds=3))


def test_duration_and_timings_of_a_run(conn: sqlite3.Connection, now: datetime) -> None:
    run_id = start_run(conn, "compile", now=now)
    assert recent_runs(conn)[0].duration_seconds is None  # still running
    finish_run(conn, run_id, "ok", now=now + timedelta(seconds=75), timings={"prune": 1.5})
    run = recent_runs(conn)[0]
    assert (run.duration_seconds, run.timings) == (75, {"prune": 1.5})
    assert run.compile_stats is None


_STATS = CompileStats(
    listed=3,
    unique=2,
    rejected=1,
    allowlisted=0,
    home=0,
    tiers={"high": 0, "medium": 1, "low": 1},
    sources={"a": SourceShare(2, 1), "b": SourceShare(1, 0)},
)


def test_compile_stats_and_timings_share_one_flat_stats_object(
    conn: sqlite3.Connection, now: datetime
) -> None:
    # The stored shape predates this API: Compile Stats keys, then "timings".
    run_id = start_run(conn, "compile", now=now)
    finish_run(conn, run_id, "ok", now=now, compile_stats=_STATS, timings={"prune": 0.5})
    stored = json.loads(conn.execute("SELECT stats FROM runs").fetchone()[0])
    assert stored == {**_STATS.to_json(), "timings": {"prune": 0.5}}
    assert list(stored)[-1] == "timings"
    run = recent_runs(conn)[0]
    assert (run.compile_stats, run.timings) == (_STATS, {"prune": 0.5})


def test_a_run_that_recorded_neither_stores_an_empty_object(
    conn: sqlite3.Connection, now: datetime
) -> None:
    run_id = start_run(conn, "fetch", now=now, source_id="s")
    finish_run(conn, run_id, "failed", now=now, error="boom")
    assert conn.execute("SELECT stats FROM runs").fetchone()[0] == "{}"


def test_a_compile_from_before_compile_stats_reads_back_without_them(
    conn: sqlite3.Connection, now: datetime
) -> None:
    run_id = start_run(conn, "compile", now=now)
    finish_run(conn, run_id, "ok", now=now)
    conn.execute("UPDATE runs SET stats = ? WHERE id = ?", ('{"timings": {"score": 2.0}}', run_id))
    run = recent_runs(conn)[0]
    assert (run.compile_stats, run.timings) == (None, {"score": 2.0})


def test_a_run_from_before_timings_has_none(conn: sqlite3.Connection, now: datetime) -> None:
    run_id = start_run(conn, "fetch", now=now, source_id="s")
    finish_run(conn, run_id, "ok", now=now)
    assert recent_runs(conn)[0].timings == {}


def test_recorded_run_records_the_outcome_and_the_stage_timings(
    conn: sqlite3.Connection, now: datetime
) -> None:
    with recorded_run(conn, "fetch", now=now, source_id="a") as run:
        with run.timer.stage("download"):
            pass
        run.finish("ok", counts=FetchCounts(parsed=2, valid=2, invalid=0, added=2, removed=0))
    (row,) = recent_runs(conn)
    assert (row.id, row.type, row.source_id, row.status) == (run.id, "fetch", "a", "ok")
    assert row.timings == {"download": 0.0}
    assert row.compile_stats is None
    assert row.fetch_counts.valid == 2


def test_recorded_run_stores_the_compile_stats_with_the_timings(
    conn: sqlite3.Connection, now: datetime
) -> None:
    stats = CompileStats(listed=5, unique=4, rejected=0, allowlisted=1, home=0)
    with recorded_run(conn, "compile", now=now) as run:
        run.finish("blocked", error="shrank", compile_stats=stats)
    (row,) = recent_runs(conn)
    assert (row.status, row.error) == ("blocked", "shrank")
    assert row.compile_stats == stats
    assert row.timings == {}


def test_recorded_run_fails_the_run_when_the_block_raises(
    conn: sqlite3.Connection, now: datetime
) -> None:
    with pytest.raises(OSError, match="disk full"), recorded_run(conn, "compile", now=now):
        raise OSError("disk full")
    (row,) = recent_runs(conn)
    assert (row.status, row.error) == ("failed", "OSError: disk full")
    assert row.finished_at is not None
    assert (row.compile_stats, row.timings) == (None, {})


def test_recorded_run_keeps_an_outcome_recorded_before_the_block_raised(
    conn: sqlite3.Connection, now: datetime
) -> None:
    def finish_then_fail() -> None:
        with recorded_run(conn, "compile", now=now) as run:
            run.finish("ok")
            raise ValueError("later")

    with pytest.raises(ValueError, match="later"):
        finish_then_fail()
    (row,) = recent_runs(conn)
    assert (row.status, row.error) == ("ok", None)


def test_recorded_run_without_an_outcome_is_failed_and_raises(
    conn: sqlite3.Connection, now: datetime
) -> None:
    with (
        pytest.raises(RuntimeError, match="without an outcome"),
        recorded_run(conn, "fetch", now=now, source_id="a"),
    ):
        pass
    (row,) = recent_runs(conn)
    assert (row.status, row.error) == ("failed", "ended without an outcome")
