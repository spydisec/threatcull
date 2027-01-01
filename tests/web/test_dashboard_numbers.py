# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard counts what devices are served and the Source changes that matter."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.web.conftest import services_of
from threatcull.clock import utcnow
from threatcull.store.db import open_database
from threatcull.store.outputs import ensure_default_outputs
from threatcull.store.runs import (
    CompileCounts,
    CompileStats,
    FetchCounts,
    Run,
    RunStatus,
    finish_run,
    start_run,
)
from threatcull.web.dashboard import build_dashboard, source_changes


@pytest.fixture
def conn(client: TestClient, tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_database(tmp_path)
    try:
        yield connection
    finally:
        connection.close()


def compile_run(conn: sqlite3.Connection, status: RunStatus, medium: int, minutes_ago: int) -> None:
    """Record a finished Compile that kept ``medium`` IPs in ip-medium."""
    now = utcnow() - timedelta(minutes=minutes_ago)
    run_id = start_run(conn, "compile", now=now)
    stats = CompileStats(
        listed=medium,
        unique=medium,
        rejected=0,
        allowlisted=0,
        home=0,
        tiers={"medium": medium},
        kinds={"ip": {"medium": medium}},
    )
    finish_run(
        conn,
        run_id,
        status,
        now=now,
        counts=CompileCounts(outputs={"ip-medium": medium}),
        error="Output ip-medium would shrink" if status == "blocked" else None,
        compile_stats=stats,
    )


def test_a_blocked_compile_does_not_replace_the_published_numbers(
    client: TestClient, conn: sqlite3.Connection
) -> None:
    ensure_default_outputs(conn)
    compile_run(conn, "ok", 4000, minutes_ago=30)
    compile_run(conn, "ok", 4667, minutes_ago=20)
    compile_run(conn, "blocked", 161, minutes_ago=10)
    context = build_dashboard(conn, services_of(client), utcnow())
    assert context["last_compile"].status == "blocked"
    assert context["stats"].kept("ip") == 4667
    changes = {now.name: now for _, now in context["output_rows"]}
    assert changes["ip-medium"].count == 4667
    assert changes["ip-medium"].change == 667
    assert context["chart_data"]["day"]["ip"] == [4000, 4667]


def test_a_not_modified_fetch_does_not_hide_the_change_before_it() -> None:
    def fetch(run_id: int, status: RunStatus, added: int) -> Run:
        counts = FetchCounts(added=added).to_json()
        return Run(run_id, "fetch", "a", "t", f"t{run_id}", status, counts, None)

    newest_first = [fetch(3, "not_modified", 0), fetch(2, "ok", 148), fetch(1, "ok", 9)]
    change = source_changes(newest_first)["a"]
    assert (change.status, change.added) == ("ok", 148)
    assert change.at == "t3"  # but the Source was last fetched then, not at t2
    # Only unchanged Fetches: the newest one still shows.
    only = source_changes([fetch(3, "not_modified", 0)])["a"]
    assert only.status == "not_modified"
    # A failure after the change is the news.
    failed = source_changes([fetch(4, "failed", 0), fetch(2, "ok", 148)])["a"]
    assert failed.status == "failed"


def test_the_24h_trend_counts_domains(client: TestClient, conn: sqlite3.Connection) -> None:
    for minutes_ago in (20, 10):
        now = utcnow() - timedelta(minutes=minutes_ago)
        run_id = start_run(conn, "compile", now=now)
        stats = CompileStats(10, 10, 0, 0, 0, kinds={"domain": {"low": 100 + minutes_ago}})
        finish_run(conn, run_id, "ok", now=now, compile_stats=stats)
    context = build_dashboard(conn, services_of(client), utcnow())
    assert context["chart_data"]["day"]["domain"] == [120, 110]
    assert context["chart_data"]["day"]["delta"]["domain"] == -10
