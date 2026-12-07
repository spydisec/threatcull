# SPDX-License-Identifier: AGPL-3.0-only
"""run_pipeline: Fetch, then Compile, for the CLI and the PipelineRunner."""

import sqlite3
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import NoReturn

import pytest

from tests.factories import make_entry
from threatcull import pipeline
from threatcull.fetcher import FetchError, FetchResult
from threatcull.fetching import FetchOutcome
from threatcull.pipeline import failed_sources, run_pipeline
from threatcull.source_key import SourceKey
from threatcull.store.errors import PolicyError
from threatcull.store.outputs import ensure_default_outputs
from threatcull.store.runs import recent_runs
from threatcull.store.sources import set_enabled, sync_catalog

GOOD = "https://good.example/list.txt"
BAD = "https://bad.example/list.txt"


class Fetcher:
    def __init__(self) -> None:
        self.urls: list[str] = []

    def __call__(
        self, url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        self.urls.append(url)
        if url == BAD:
            raise FetchError("HTTP 500 from bad")
        return FetchResult("ok", "45.9.20.1\n45.9.20.2\n")


@pytest.fixture(autouse=True)
def _sources(conn: sqlite3.Connection) -> None:
    sync_catalog(
        conn,
        [
            make_entry(id="good", url=GOOD, default_enabled=True),
            make_entry(id="bad", url=BAD, default_enabled=True),
        ],
    )
    ensure_default_outputs(conn)


def _clock(start: datetime) -> Iterator[datetime]:
    moment = start
    while True:
        yield moment
        moment += timedelta(minutes=1)


def test_the_compile_runs_after_a_failed_fetch(
    conn: sqlite3.Connection, tmp_path: Path, now: datetime
) -> None:
    ticks = _clock(now)
    report = run_pipeline(conn, tmp_path / "out", Fetcher(), clock=lambda: next(ticks))
    assert {o.source_id: o.status for o in report.fetches} == {"good": "ok", "bad": "failed"}
    assert report.failed_sources == ("bad",)
    assert report.compile.status == "ok"
    runs = recent_runs(conn)
    assert [run.type for run in runs].count("compile") == 1
    compile_run = next(run for run in runs if run.type == "compile")
    fetch_starts = {run.started_at for run in runs if run.type == "fetch"}
    # Each step reads the clock when it starts: the Compile begins after the Fetches.
    assert all(compile_run.started_at > started for started in fetch_starts)


def test_without_a_fetcher_it_only_compiles(conn: sqlite3.Connection, tmp_path: Path) -> None:
    seen: list[tuple[FetchOutcome, ...]] = []
    report = run_pipeline(conn, tmp_path / "out", None, on_fetched=seen.append)
    assert report.fetches == ()
    assert seen == []
    assert [run.type for run in recent_runs(conn)] == ["compile"]


def test_on_fetched_sees_the_fetches_before_a_compile_that_raises(
    conn: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*args: object, **kwargs: object) -> NoReturn:
        raise RuntimeError("disk gone")

    monkeypatch.setattr(pipeline, "compile_outputs", explode)
    seen: list[tuple[FetchOutcome, ...]] = []
    with pytest.raises(RuntimeError, match="disk gone"):
        run_pipeline(conn, tmp_path / "out", Fetcher(), on_fetched=seen.append)
    (fetches,) = seen
    assert failed_sources(fetches) == ("bad",)


def test_source_ids_limit_the_fetch(conn: sqlite3.Connection, tmp_path: Path) -> None:
    fetcher = Fetcher()
    report = run_pipeline(conn, tmp_path / "out", fetcher, source_ids=["good"])
    assert fetcher.urls == [GOOD]
    assert [o.source_id for o in report.fetches] == ["good"]


def test_a_disabled_source_id_stops_the_run_before_the_compile(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    set_enabled(conn, "bad", False)
    with pytest.raises(PolicyError, match="disabled"):
        run_pipeline(conn, tmp_path / "out", Fetcher(), source_ids=["bad"])
    assert recent_runs(conn) == []


def test_failed_sources_keeps_fetch_order() -> None:
    fetches = (
        FetchOutcome("c", "failed", error="x"),
        FetchOutcome("a", "ok"),
        FetchOutcome("b", "failed", error="y"),
    )
    assert failed_sources(fetches) == ("c", "b")
