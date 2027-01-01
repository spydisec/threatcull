# SPDX-License-Identifier: AGPL-3.0-only
"""``build_dashboard`` and ``run_status_context``: the context the dashboard renders."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from tests.web.conftest import services_of
from threatcull.clock import utcnow
from threatcull.store.db import open_database
from threatcull.store.sources import set_enabled, sync_catalog
from threatcull.web.dashboard import build_dashboard
from threatcull.web.status import run_status_context


@pytest.fixture
def conn(client: TestClient, tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_database(tmp_path)
    try:
        yield connection
    finally:
        connection.close()


def test_build_dashboard_counts_failing_sources_once(
    client: TestClient, conn: sqlite3.Connection
) -> None:
    sync_catalog(
        conn,
        [
            make_entry(id="broken", name="Broken"),
            make_entry(id="new", name="New"),
            make_entry(id="allow", name="Allow", role="allowlist"),
        ],
    )
    for source_id in ("broken", "new", "allow"):
        set_enabled(conn, source_id, True)
    conn.execute("UPDATE sources SET last_error = 'HTTP 500' WHERE id = 'broken'")
    context = build_dashboard(conn, services_of(client), utcnow())
    assert context["enabled_blocklist_count"] == 2
    assert context["problems"] == "1 failing"
    assert context["waiting_count"] == 1
    assert context["health"].label == "No Compile yet"
    assert context["stats"] is None
    assert "flow" not in context
    assert context["attention_count"] == 1
    assert context["running"] is False


def test_a_failing_and_stale_source_counts_as_one_problem(
    client: TestClient, conn: sqlite3.Connection
) -> None:
    sync_catalog(conn, [make_entry(id="broken", name="Broken")])
    set_enabled(conn, "broken", True)
    conn.execute(
        "UPDATE sources SET last_error = 'HTTP 500', last_success_at = '2020-01-01T00:00:00+00:00'"
    )
    context = build_dashboard(conn, services_of(client), utcnow())
    assert context["attention_count"] == 1
    assert context["problems"] == "1 failing"  # not "1 failing, 1 Stale"


def test_run_status_context_reports_an_idle_runner(
    client: TestClient, conn: sqlite3.Connection
) -> None:
    context = run_status_context(conn, services_of(client))
    assert context["running"] is False
    assert context["last_result"] is None
    assert context["status"].running is False
