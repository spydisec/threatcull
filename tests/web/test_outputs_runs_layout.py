# SPDX-License-Identifier: AGPL-3.0-only
"""The Outputs and Runs pages: what is folded, what stays visible and how Runs read."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.clock import utcnow
from threatcull.store.db import open_database
from threatcull.store.outputs import OutputSpec, create_output
from threatcull.store.runs import CompileCounts, FetchCounts, finish_run, start_run
from threatcull.store.sources import sync_catalog

CONTROLS = '<details class="advanced output-controls"'


@pytest.fixture
def conn(client: TestClient, tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_database(tmp_path)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def outputs(conn: sqlite3.Connection) -> None:
    for name in ("one", "two"):
        create_output(conn, OutputSpec(name, "ip", frozenset({"malicious"}), "high", None, "plain"))


def _open_controls(page: str) -> list[str]:
    """The Outputs whose "Token and minimum" fold is open."""
    return re.findall(CONTROLS + r' open>\s*<summary aria-label="[^"]* for ([^"]+)"', page)


def _fetch(conn: sqlite3.Connection, counts: FetchCounts, **timings: float) -> None:
    sync_catalog(conn, [make_entry(id="src-a", name="Source A")])
    run_id = start_run(conn, "fetch", now=utcnow(), source_id="src-a")
    finish_run(conn, run_id, "ok", now=utcnow(), counts=counts, timings=timings)


def _history(client: TestClient) -> str:
    page = client.get("/runs").text
    return " ".join(page[page.index('id="runs-history"') :].split())


def test_the_create_form_opens_from_its_button(client: TestClient, logged_in: str) -> None:
    page = client.get("/outputs").text
    assert 'action="/outputs"' not in page
    assert 'href="/outputs?create=1"' in page
    opened = client.get("/outputs?create=1").text
    assert 'action="/outputs"' in opened
    assert ">Close</a>" in opened


@pytest.mark.usefixtures("outputs")
def test_token_and_minimum_start_folded_for_every_output(
    client: TestClient, logged_in: str
) -> None:
    page = client.get("/outputs").text
    assert page.count(CONTROLS) == 2
    assert _open_controls(page) == []
    assert "The old one stops working at once." in page
    assert "at least this many lists agree on." in page


@pytest.mark.usefixtures("outputs")
def test_a_refused_change_opens_only_that_outputs_controls(
    client: TestClient, logged_in: str
) -> None:
    unconfirmed = client.post("/outputs/two/rotate", data={"csrf": logged_in})
    assert unconfirmed.status_code == 400
    assert _open_controls(unconfirmed.text) == ["two"]
    too_low = client.post("/outputs/one/min-lists", data={"csrf": logged_in, "min_lists": "0"})
    assert too_low.status_code == 400
    assert _open_controls(too_low.text) == ["one"]


def test_a_fetch_shows_its_changes_and_folds_its_timings(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    _fetch(conn, FetchCounts(parsed=1300, valid=1204, invalid=4, added=412), download=2.0)
    history = _history(client)
    assert "<strong>Source A</strong>" in history
    assert '+412 <div class="sub">' in history  # and no "-0" after it
    assert "1,204 valid, 4 invalid" in history
    assert re.search(
        r"<details[^>]*> <summary[^>]*>[^<]+</summary> <ul[^>]*><li>download 2", history
    )


def test_a_fetch_without_changes_says_so(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    _fetch(conn, FetchCounts(parsed=5, valid=5))
    assert "no changes" in _history(client)


def test_a_compile_folds_its_counts_and_keeps_its_error_visible(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    run_id = start_run(conn, "compile", now=utcnow())
    counts = CompileCounts(outputs={"one": 7, "two": 1200}, home_hits=3)
    finish_run(conn, run_id, "blocked", now=utcnow(), counts=counts, error="two would shrink")
    history = _history(client)
    assert "<strong>All Outputs</strong>" in history
    fold = history[history.index(">2 Outputs</summary>") :]
    assert fold.index("1,200") < fold.index("home_hits") < fold.index("</details>")
    assert fold.index("</details>") < fold.index("two would shrink")


def test_not_modified_reads_unchanged_but_keeps_its_value(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    sync_catalog(conn, [make_entry(id="src-a", name="Source A")])
    run_id = start_run(conn, "fetch", now=utcnow(), source_id="src-a")
    finish_run(conn, run_id, "not_modified", now=utcnow())
    history = _history(client)
    assert ">unchanged</span>" in history
    assert ">not_modified<" not in history
    assert 'data-state="fetch not_modified"' in history


def test_force_compile_turns_red_only_when_it_is_needed(
    client: TestClient, logged_in: str, conn: sqlite3.Connection
) -> None:
    assert '<details class="card" id="force-compile">' in client.get("/runs").text
    run_id = start_run(conn, "compile", now=utcnow())
    finish_run(conn, run_id, "blocked", now=utcnow(), error="shrink")
    assert '<details class="card danger" id="force-compile" open>' in client.get("/runs").text
