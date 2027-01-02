# SPDX-License-Identifier: AGPL-3.0-only
"""Faults found while testing the redesigned web UI, kept from coming back."""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.web.conftest import services_of
from tests.web.test_dashboard_numbers import compile_run
from threatcull.clock import ts, utcnow
from threatcull.store.db import open_database
from threatcull.web.jobs import PipelineRunner, RunResult
from threatcull.web.templating import STATIC_DIR, static_url


def test_static_addresses_change_with_the_file() -> None:
    """Browsers reuse a cached copy for a fixed address, so an upgrade would keep old styles."""
    for name in ("app.css", "htmx.min.js", "islands.js"):
        assert re.fullmatch(rf"/static/{re.escape(name)}\?v=[0-9a-f]{{12}}", static_url(name))
        assert (STATIC_DIR / name).is_file()


def test_every_page_asset_is_versioned_and_loads(client: TestClient, logged_in: str) -> None:
    page = client.get("/").text
    assets = re.findall(r'(?:href|src)="(/static/[^"]+\.(?:css|js)[^"]*)"', page)
    assert len(assets) == 3
    for asset in assets:
        assert "?v=" in asset
        assert client.get(asset).status_code == 200


@pytest.mark.parametrize(("status", "hidden"), [("ok", True), ("failed", False)])
def test_the_dashboard_hides_the_idle_line_only_after_a_good_run(
    client: TestClient, logged_in: str, status: str, hidden: bool
) -> None:
    runner = services_of(client).runner
    assert isinstance(runner, PipelineRunner)
    error = None if status == "ok" else "disk full"
    runner.last_result = RunResult(status=status, error=error, finished_at=ts(utcnow()))  # type: ignore[arg-type]
    page = client.get("/").text
    assert "Last run from this server" in page
    assert ('class="run-idle"' in page) is hidden


def test_the_badge_is_not_healthy_after_a_run_that_crashed(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        compile_run(conn, "ok", 5, minutes_ago=60)
    finally:
        conn.close()
    assert "Pipeline healthy" in client.get("/").text
    runner = services_of(client).runner
    assert isinstance(runner, PipelineRunner)
    runner.last_result = RunResult(status="failed", error="disk full", finished_at=ts(utcnow()))
    page = client.get("/").text
    assert "Last run failed" in page
    assert "Pipeline healthy" not in page


def test_a_trend_of_empty_compiles_says_so(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        for minutes in (timedelta(hours=2), timedelta(minutes=5)):
            compile_run(conn, "ok", 0, minutes_ago=int(minutes.total_seconds() // 60))
    finally:
        conn.close()
    assert "Nothing to block in this period." in client.get("/").text


def test_a_cap_too_large_to_store_is_a_form_error(client: TestClient, logged_in: str) -> None:
    form = {
        "csrf": logged_in,
        "name": "huge",
        "kind": "ip",
        "format": "plain",
        "min_tier": "high",
        "categories": "malicious",
        "max_entries": "9" * 30,
    }
    response = client.post("/outputs", data=form)
    assert response.status_code == 400
    assert 'id="create-output-error"' in response.text
    assert 'value="huge"' in response.text
