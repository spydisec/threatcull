# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard and the Runs page stay current after a run, an expired session gets a
notice in the dashboard, and the Runs page says what the last run did."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from tests.web.conftest import services_of
from tests.web.test_dashboard_numbers import compile_run
from threatcull.clock import utcnow
from threatcull.store.db import open_database
from threatcull.store.runs import finish_run, start_run
from threatcull.store.sources import sync_catalog
from threatcull.web.jobs import PipelineRunner, RunResult

FORCE_OPEN = re.compile(r'id="force-compile"[^>]* open')
STATUS_SEEN = re.compile(r'hx-get="/partials/status\?seen=(\d+)"')


@pytest.fixture
def conn(client: TestClient, tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_database(tmp_path)
    try:
        yield connection
    finally:
        connection.close()


def _runner(client: TestClient) -> PipelineRunner:
    runner = services_of(client).runner
    assert isinstance(runner, PipelineRunner)
    return runner


# ---- Dashboard ---------------------------------------------------------------------


def test_dashboard_fragment_logged_out_is_the_expired_notice(client: TestClient) -> None:
    """Never the login page swapped into the dashboard; 286 tells htmx to stop polling."""
    response = client.get("/partials/dashboard", follow_redirects=False)
    assert response.status_code == 286
    assert "Session expired" in response.text
    assert "<html" not in response.text
    assert "hx-get" not in response.text


def test_dashboard_body_refreshes_when_a_run_finishes(client: TestClient, logged_in: str) -> None:
    assert 'hx-trigger="every 60s, run-finished from:body"' in client.get("/").text


def test_status_fragment_announces_a_finished_run(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    seen = STATUS_SEEN.search(client.get("/partials/status").text)
    assert seen is not None
    unchanged = client.get(f"/partials/status?seen={seen.group(1)}")
    assert "HX-Trigger" not in unchanged.headers
    compile_run(conn, "ok", 5, minutes_ago=1)
    # The page rendered before the Compile still carries the old id.
    changed = client.get(f"/partials/status?seen={seen.group(1)}")
    assert changed.headers.get("HX-Trigger") == "run-finished"
    fresh = STATUS_SEEN.search(changed.text)
    assert fresh is not None
    assert int(fresh.group(1)) > int(seen.group(1))
    again = client.get(f"/partials/status?seen={fresh.group(1)}")
    assert "HX-Trigger" not in again.headers


# ---- Runs page ---------------------------------------------------------------------


def test_runs_page_refreshes_its_result_and_history_when_a_run_finishes(
    client: TestClient, logged_in: str
) -> None:
    page = client.get("/runs").text
    assert 'hx-trigger="run-finished from:body"' in page
    assert 'hx-select-oob="#run-result,#force-compile,#runs-count,#runs-history"' in page
    for region in ("run-result", "force-compile", "runs-count", "runs-history"):
        assert f'id="{region}"' in page


def test_runs_result_after_a_forced_compile_names_it_and_skips_fetch_rows(
    client: TestClient, logged_in: str
) -> None:
    _runner(client).last_result = RunResult(
        "ok",
        reasons=("Output ip-medium would shrink from 4,667 to 161 (limit 50%)",),
        finished_at="2026-12-01T10:00:00+00:00",
        trigger="force_compile",
    )
    page = client.get("/runs").text
    assert "Sources fetched" not in page
    assert "Failed Sources" not in page
    assert "<dt>Guard</dt>" not in page
    assert "Guard overridden" in page
    assert "started by Force Compile" in page


def test_runs_result_after_run_now_shows_the_fetch(client: TestClient, logged_in: str) -> None:
    _runner(client).last_result = RunResult(
        "blocked",
        fetched=3,
        reasons=("Output ip-medium would shrink from 4,667 to 161 (limit 50%)",),
        finished_at="2026-12-01T10:00:00+00:00",
        trigger="run_now",
    )
    page = client.get("/runs").text
    assert "Sources fetched" in page
    assert "<dt>Guard</dt>" in page
    assert "started by Run now" in page


def test_force_compile_card_stays_closed_while_running(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    compile_run(conn, "blocked", 5, minutes_ago=1)
    assert FORCE_OPEN.search(client.get("/runs").text)
    runner = _runner(client)
    assert runner._claim("force_compile", fetch=False)
    try:
        page = client.get("/runs").text
    finally:
        runner._release()
    assert not FORCE_OPEN.search(page)


def test_force_compile_copy_when_nothing_is_blocked(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    compile_run(conn, "ok", 5, minutes_ago=1)
    page = client.get("/runs").text
    assert "Nothing is blocked right now" in page
    assert "publishes Outputs the guard blocked" not in page
    compile_run(conn, "blocked", 5, minutes_ago=0)
    page = client.get("/runs").text
    assert "Nothing is blocked right now" not in page
    assert "publishes Outputs the guard blocked" in page


def test_force_compile_error_focuses_the_checkbox(client: TestClient, logged_in: str) -> None:
    response = client.post("/runs/compile-force", data={"csrf": logged_in})
    assert response.status_code == 400
    box = re.search(r'<input type="checkbox" name="confirm"[^>]*>', response.text)
    assert box is not None
    assert "autofocus" in box.group(0)
    assert 'aria-describedby="force-error"' in box.group(0)
    assert 'id="force-error"' in response.text


def test_runs_history_copy_filter_and_scroll_region(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    sync_catalog(conn, [make_entry(id="src-a", name="Source A")])
    now = utcnow()
    run_id = start_run(conn, "fetch", now=now, source_id="src-a")
    finish_run(conn, run_id, "not_modified", now=now)
    page = client.get("/runs").text
    assert "The last Run." in page
    assert "The last 1 Runs" not in page
    assert '<option value="not_modified">unchanged</option>' in page
    assert '<option value="running">running</option>' in page
    assert "data-filter-empty" in page
    assert "Source A" in page
    assert "unchanged upstream" in page
    assert re.search(r'<div class="table-wrap" tabindex="0" role="region" aria-label="[^"]+"', page)
    compile_run(conn, "ok", 5, minutes_ago=0)
    assert "The last 2 Runs." in client.get("/runs").text


def test_runs_search_toolbar_is_there_before_the_first_run(
    client: TestClient, logged_in: str
) -> None:
    # The run-finished refresh swaps the History in, not the toolbar above it, so the
    # toolbar must exist even while there is nothing to search yet.
    page = client.get("/runs").text
    assert 'data-filter-for="runs-table"' in page
