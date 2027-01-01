# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard header."""

from pathlib import Path

from fastapi.testclient import TestClient

from tests.test_compiling import _setup
from threatcull.clock import utcnow
from threatcull.compiling import compile_outputs
from threatcull.store.db import open_database


def test_dashboard_header_run_now_starts_a_run(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
    finally:
        conn.close()
    page = client.get("/").text
    head = page[page.index('class="page-head"') : page.index("</header>")]
    assert 'href="/runs">Run now' not in head
    assert '<form method="post" action="/runs/now"' in head


def test_a_fresh_install_has_one_run_now_button(client: TestClient, logged_in: str) -> None:
    page = client.get("/").text
    assert page.count('action="/runs/now"') == 1
    assert page.index('action="/runs/now"') > page.index("Getting started")
