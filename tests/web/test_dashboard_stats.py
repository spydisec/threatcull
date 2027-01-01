# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard's Tier bars, Source table and Compile trend."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import apply_listing, make_entry
from tests.test_compiling import _setup
from threatcull.clock import utcnow
from threatcull.compiling import compile_outputs
from threatcull.indicators import Indicator
from threatcull.store.db import open_database
from threatcull.store.outputs import OutputSpec, create_output
from threatcull.store.runs import CompileStats, Run, SourceShare, compile_history
from threatcull.store.settings import load_settings, save_settings
from threatcull.store.sources import sync_catalog
from threatcull.web.dashboard import (
    Health,
    OutputChange,
    SourceChange,
    chart_data,
    health,
    output_changes,
    source_rows,
    tier_bars,
    trend_view,
)

STATS = CompileStats(
    listed=900,
    unique=600,
    rejected=100,
    allowlisted=40,
    home=10,
    tiers={"high": 50, "medium": 150, "low": 350},
    sources={"a": SourceShare(700, 400), "b": SourceShare(200, 0)},
)


def _run(stamp: str, stats: CompileStats) -> Run:
    return Run(1, "compile", None, stamp, stamp, "ok", {}, None, (), stats)


def test_source_rows_list_problems_first_then_the_largest() -> None:
    states = {"new": "never fetched", "b": "ok", "a": "ok", "old": "Stale", "down": "failed"}
    change = SourceChange("ok", 3, 1, "t")
    rows = source_rows(STATS, {"a": "Source A"}, states, {"a": change})
    assert [(r.name, r.state, r.entries) for r in rows] == [
        ("down", "failed", None),
        ("old", "Stale", None),
        ("Source A", "ok", 700),
        ("b", "ok", 200),
        ("new", "never fetched", None),
    ]
    assert rows[2].unique_share == 400 / 700
    assert rows[2].change == change
    assert rows[0].unique_share is None


def test_tier_bars_fill_the_width_and_keep_a_small_tier_visible() -> None:
    counts = {"high": 1, "medium": 0, "low": 999_999}
    [bar] = tier_bars(replace(STATS, kinds={"ip": {}, "domain": counts}))
    assert bar.label == "Domains"
    high, medium, low = bar.segments
    assert high.width > 1
    assert medium.width == 0
    assert round(low.x + low.width, 6) == 100
    # Runs from before the kinds were counted still show their Tiers.
    assert [b.label for b in tier_bars(STATS)] == ["All"]


def test_source_rows_name_the_closest_match() -> None:
    sources = {
        "x": SourceShare(1000, 0, "y", 759),
        "y": SourceShare(100_000, 0, "x", 759),
        "gone": SourceShare(3, 0, "dropped", 3),
        "alone": SourceShare(2, 2),
    }
    rows = source_rows(
        replace(STATS, sources=sources),
        {"x": "List X", "y": "List Y"},
        dict.fromkeys(sources, "ok"),
        {},
    )
    assert {row.name: row.closest_text for row in rows} == {
        "List X": "75% in List Y",  # rounded down
        "List Y": "<1% in List X",
        "gone": "100% in dropped",
        "alone": "-",
    }


def test_chart_data_buckets_the_trends() -> None:
    stats = CompileStats(
        listed=10,
        unique=10,
        rejected=0,
        allowlisted=0,
        home=0,
        tiers={"high": 1, "medium": 2, "low": 7},
        kinds={
            "ip": {"high": 1, "medium": 2, "low": 3},
            "domain": {"high": 0, "medium": 0, "low": 4},
        },
    )
    now = datetime(2026, 9, 25, 12, 0, tzinfo=UTC)
    history = [
        _run("2026-09-20T10:00:00+00:00", stats),
        _run("2026-09-25T09:00:00+00:00", stats),
        _run("2026-09-25T11:00:00+00:00", stats),
    ]
    data = chart_data(history, now=now)
    assert data["day"]["labels"] == ["09:00", "11:00"]
    assert data["day"]["ip"] == [6, 6]
    assert data["day"]["delta"] == {"ip": 0, "domain": 0}
    assert data["month"]["labels"] == ["Sep 20", "Sep 25"]
    view = trend_view(data)
    assert view["first"] == "month"
    assert view["kinds"] == [("ip", "IPs"), ("domain", "Domains")]
    # On the first day only the 24-hour view has a line to draw.
    assert trend_view(chart_data(history[1:], now=now))["first"] == "day"


def test_chart_labels_and_days_follow_tz(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "Australia/Melbourne")  # UTC+10 in September
    history = [
        _run("2026-09-24T15:00:00+00:00", STATS),  # Sep 25 01:00 in Melbourne
        _run("2026-09-25T09:00:00+00:00", STATS),  # Sep 25 19:00 in Melbourne
    ]
    data = chart_data(history, now=datetime(2026, 9, 25, 12, 0, tzinfo=UTC))
    assert data["day"]["labels"] == ["01:00", "19:00"]
    assert data["month"]["labels"] == ["Sep 25"]  # one local day, one point


def test_health_reports_the_worst_problem_first() -> None:
    ok = _run("2026-09-25T09:00:00+00:00", STATS)
    assert health(None, 0, 0).label == "No Compile yet"
    assert health(ok, 0, 0) == Health("ok", "Pipeline healthy")
    assert health(ok, 0, 2).tone == "warn"
    assert health(ok, 1, 0).label == "Sources need attention: 1 failing"
    blocked = Run(2, "compile", None, "t", "t", "blocked", {}, None)
    assert health(blocked, 0, 0).label == "Compile blocked by the Shrink Guard"


def test_output_changes_compare_the_last_two_compiles() -> None:
    spec_a = OutputSpec("a", "ip", frozenset({"malicious"}), "low", None, "plain", last_count=5)
    spec_b = OutputSpec("b", "ip", frozenset({"malicious"}), "low", None, "plain")
    compiles = [
        Run(1, "compile", None, "t1", "t1", "ok", {"a": 4}, None),
        Run(2, "compile", None, "t2", "t2", "ok", {"a": 7, "b": 1}, None),
    ]
    assert output_changes([spec_a, spec_b], compiles) == [
        OutputChange("a", 7, 3),
        OutputChange("b", 1, None),
    ]


def test_dashboard_shows_the_flow_after_a_compile(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    assert "No Compile has run yet" in client.get("/").text
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow() - timedelta(minutes=5))
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
        assert len(compile_history(conn)) == 2
    finally:
        conn.close()
    page = client.get("/").text
    assert "removed: 1 duplicate" in page
    assert "IPs to block" in page
    assert "Source A" in page
    assert 'data-chart="day-ip"' in page
    assert 'id="chart-data"' in page


def test_the_overlap_table_shows_the_closest_match(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
    finally:
        conn.close()
    page = client.get("/").text
    assert "Closest match" in page
    assert "10% in Source B" in page
    assert "100% in Source A" in page


def test_a_run_from_before_the_closest_match_still_displays(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
        conn.execute(
            "UPDATE runs SET stats = json_set(stats, '$.sources', json(?))",
            ('{"a": [10, 9], "b": [1, 0]}',),
        )
    finally:
        conn.close()
    response = client.get("/")
    assert response.status_code == 200
    assert "Closest match" in response.text
    assert "% in Source" not in response.text


def test_the_tier_legend_follows_the_tier_settings(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        save_settings(conn, replace(load_settings(conn), tier_high=4, tier_medium=2))
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
    finally:
        conn.close()
    page = client.get("/").text
    assert "High: 4 or more independent Sources list it" in page
    assert "Medium: 2 or more" in page
    assert "three or more" not in page


def test_dashboard_fragment_is_only_the_dashboard_body(client: TestClient, logged_in: str) -> None:
    response = client.get("/partials/dashboard")
    assert response.status_code == 200
    assert "<html" not in response.text
    assert 'id="dashboard-body"' in response.text
    assert 'hx-trigger="every 60s, run-finished from:body"' in response.text


def test_a_blocked_compile_explains_itself_and_links_to_force_compile(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        now = utcnow()
        _setup(conn, now)
        compile_outputs(conn, tmp_path / "outputs", now=now)
        later = now + timedelta(minutes=1)
        apply_listing(
            conn, "a", {Indicator("45.9.20.1", "ip")}, now=later, etag=None, last_modified=None
        )
        assert compile_outputs(conn, tmp_path / "outputs", now=later).status == "blocked"
    finally:
        conn.close()
    page = client.get("/").text
    assert "Outputs not updated" in page
    assert "/runs#force-compile" in page
    assert 'id="force-compile" open' in client.get("/runs").text


def test_a_fresh_install_offers_run_now_for_the_first_compile(
    client: TestClient, logged_in: str
) -> None:
    page = client.get("/").text
    assert "first Compile" in page
    assert 'action="/runs/now"' in page
    assert "data-chart=" not in page


def test_one_compile_says_when_the_trend_fills_in(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
    finally:
        conn.close()
    page = client.get("/").text
    assert "data-chart=" not in page
    assert "fills in as Compiles run" in page


def test_long_tables_stop_at_ten_rows_and_link_to_the_rest(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        ids = [f"s{i:02}" for i in range(12)]
        entries = [
            make_entry(id=i, name=f"List {i}", url=f"https://{i}.example/1", default_enabled=True)
            for i in ids
        ]
        sync_catalog(conn, entries)
        for name in ids:
            create_output(
                conn, OutputSpec(name, "ip", frozenset({"malicious"}), "low", None, "plain")
            )
            apply_listing(conn, name, {Indicator("45.9.20.1", "ip")}, now=utcnow())
        conn.execute("UPDATE sources SET last_error = 'HTTP 404' WHERE id = 's11'")
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
    finally:
        conn.close()
    page = client.get("/").text
    assert "See all 12 Sources" in page
    assert "See all 12 Outputs" in page
    assert "1 of 12 Sources needs attention: 1 failing." in page
    assert "List s11" in page  # the failing one leads, so the cut never hides it
    assert "List s10" not in page


def test_health_warns_about_frozen_sources() -> None:
    ok = _run("2026-09-25T09:00:00+00:00", STATS)
    assert health(ok, 0, 0, frozen=2) == Health("warn", "Sources need attention: 2 frozen")


def test_dashboard_counts_frozen_sources(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
        conn.execute(
            "UPDATE sources SET last_changed_at = '2021-10-06T00:00:00+00:00' WHERE id = 'a'"
        )
    finally:
        conn.close()
    html = client.get("/").text
    assert "1 of 2 Sources needs attention: 1 frozen." in html
    assert "Sources need attention: 1 frozen" in html
