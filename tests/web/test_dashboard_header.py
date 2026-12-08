# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard header."""

from fastapi.testclient import TestClient


def test_dashboard_header_run_now_starts_a_run(client: TestClient, logged_in: str) -> None:
    page = client.get("/").text
    head = page[page.index('class="card dash-head"') : page.index("</header>")]
    assert 'href="/runs">Run now' not in head
    assert '<form method="post" action="/runs/now"' in head
