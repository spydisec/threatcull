# SPDX-License-Identifier: AGPL-3.0-only
"""``GET /api/v1/sources``, ``/outputs``, ``/runs``, ``/settings``: the read API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.clock import ts, utcnow
from threatcull.store.db import open_database
from threatcull.store.outputs import OutputSpec, create_output, record_published
from threatcull.store.runs import CompileCounts, HomeHit, finish_run, start_run
from threatcull.store.sources import sync_catalog

SOURCE = make_entry(id="test-source", name="Test Source", default_enabled=True)
OUTPUT_SPEC = OutputSpec("ip-high", "ip", frozenset({"malicious"}), "high", None, "plain")

SOURCE_KEYS = {
    "last_changed_at",
    "frozen",
    "id",
    "name",
    "family",
    "url",
    "format",
    "kind",
    "role",
    "category",
    "refresh_minutes",
    "custom",
    "enabled",
    "disabled_reason",
    "last_success_at",
    "last_attempt_at",
    "last_error",
    "key",
}
OUTPUT_KEYS = {
    "name",
    "kind",
    "categories",
    "min_tier",
    "max_entries",
    "format",
    "last_count",
    "last_published_at",
    "feed_path",
}
RUN_KEYS = {
    "id",
    "type",
    "source_id",
    "started_at",
    "finished_at",
    "duration_seconds",
    "timings",
    "status",
    "counts",
    "error",
    "home_hits",
}
SETTINGS_KEYS = {
    "frozen_after_days",
    "active_window_days",
    "retention_days",
    "stale_after_hours",
    "tier_high",
    "tier_medium",
    "max_shrink",
    "max_stale_ratio",
}


def _seed(tmp_path: Path) -> None:
    conn = open_database(tmp_path)
    try:
        sync_catalog(conn, [SOURCE])
        create_output(conn, OUTPUT_SPEC)
        record_published(conn, OUTPUT_SPEC.name, 3, now=utcnow(), groups={})
        run_id = start_run(conn, "compile", now=utcnow())
        finish_run(
            conn, run_id, "ok", now=utcnow(), counts=CompileCounts(outputs={OUTPUT_SPEC.name: 3})
        )
    finally:
        conn.close()


@pytest.mark.parametrize(
    "path", ["/api/v1/sources", "/api/v1/outputs", "/api/v1/runs", "/api/v1/settings"]
)
def test_read_api_is_401_json_when_logged_out(client: TestClient, path: str) -> None:
    response = client.get(path)
    assert response.status_code == 401
    assert response.json() == {"detail": "authentication required"}


def test_api_sources_lists_a_source(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    _seed(tmp_path)
    response = client.get("/api/v1/sources")
    assert response.status_code == 200
    body = response.json()
    assert any(source["name"] == SOURCE.name for source in body)


def test_api_sources_returns_exactly_the_allow_listed_keys(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    body = client.get("/api/v1/sources").json()
    assert len(body) == 1
    assert set(body[0].keys()) == SOURCE_KEYS


def test_api_outputs_never_contains_a_feed_token_hash(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.get("/api/v1/outputs")
    assert response.status_code == 200
    assert "feed_token_hash" not in response.text
    assert "token" not in response.text.lower()
    body = response.json()
    assert any(output["name"] == OUTPUT_SPEC.name for output in body)


def test_api_outputs_returns_exactly_the_allow_listed_keys(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    body = client.get("/api/v1/outputs").json()
    assert len(body) == 1
    assert set(body[0].keys()) == OUTPUT_KEYS


def test_api_outputs_gives_the_feed_path_without_a_token(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    (output,) = client.get("/api/v1/outputs").json()
    assert output["feed_path"] == f"/o/{OUTPUT_SPEC.name}"


def test_api_runs_default_limit_returns_recent_runs(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.get("/api/v1/runs")
    assert response.status_code == 200
    body = response.json()
    assert any(run["status"] == "ok" for run in body)


def test_api_runs_returns_exactly_the_allow_listed_keys(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    body = client.get("/api/v1/runs").json()
    assert len(body) == 1
    assert set(body[0].keys()) == RUN_KEYS


def test_api_runs_show_counts_and_own_network_hits(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        run_id = start_run(conn, "compile", now=utcnow())
        finish_run(
            conn,
            run_id,
            "ok",
            now=utcnow(),
            counts=CompileCounts(outputs={"ip-high": 3}, home_hits=2),
            home_hits=[HomeHit("45.9.0.0/16", ("b",)), HomeHit("45.9.20.3", ("a", "b"))],
        )
        fetch_id = start_run(conn, "fetch", now=utcnow(), source_id="a")
        finish_run(conn, fetch_id, "not_modified", now=utcnow())
    finally:
        conn.close()
    compile_run, fetch_run = sorted(client.get("/api/v1/runs").json(), key=lambda r: r["id"])
    assert compile_run["counts"] == {"ip-high": 3, "home_hits": 2}
    assert compile_run["home_hits"] == [
        {"value": "45.9.0.0/16", "source_ids": ["b"]},
        {"value": "45.9.20.3", "source_ids": ["a", "b"]},
    ]
    assert (fetch_run["counts"], fetch_run["home_hits"]) == ({}, [])


@pytest.mark.parametrize("limit", [0, 201, -1])
def test_api_runs_limit_out_of_range_is_422(client: TestClient, logged_in: str, limit: int) -> None:
    response = client.get("/api/v1/runs", params={"limit": limit})
    assert response.status_code == 422


@pytest.mark.parametrize("limit", [1, 200])
def test_api_runs_limit_boundary_is_accepted(
    client: TestClient, logged_in: str, limit: int
) -> None:
    response = client.get("/api/v1/runs", params={"limit": limit})
    assert response.status_code == 200


def test_api_settings_has_no_business_mode(client: TestClient, logged_in: str) -> None:
    response = client.get("/api/v1/settings")
    assert response.status_code == 200
    assert "business_mode" not in response.json()


def test_api_settings_returns_exactly_the_allow_listed_keys(
    client: TestClient, logged_in: str
) -> None:
    body = client.get("/api/v1/settings").json()
    assert set(body.keys()) == SETTINGS_KEYS


def test_api_me_returns_exactly_the_username_key(client: TestClient, logged_in: str) -> None:
    body = client.get("/api/v1/me").json()
    assert set(body.keys()) == {"username"}


def test_api_status_reports_idle_state_and_unpublished_outputs(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.get("/api/v1/status")
    assert response.status_code == 200
    body = response.json()
    assert body["running"] is False
    assert body["step"] is None
    assert body["unpublished_outputs"] == []  # _seed publishes its Output
    assert set(body) >= {"trigger", "elapsed_seconds", "next_compile_at", "retries_waiting"}


def test_api_status_needs_authentication(client: TestClient) -> None:
    assert client.get("/api/v1/status").status_code == 401


def test_api_status_reports_storage(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    _seed(tmp_path)
    body = client.get("/api/v1/status").json()
    assert body["database_bytes"] > 0
    assert body["outputs_bytes"] >= 0


def test_api_sources_reports_a_frozen_source(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    conn = open_database(tmp_path)
    try:
        conn.execute(
            "UPDATE sources SET last_success_at = ?, last_changed_at = '2021-10-06T00:00:00+00:00'",
            (ts(utcnow()),),
        )
    finally:
        conn.close()
    source = client.get("/api/v1/sources").json()[0]
    assert source["last_changed_at"] == "2021-10-06T00:00:00+00:00"
    assert source["frozen"] is True
    assert client.get("/api/v1/settings").json()["frozen_after_days"] == 30
