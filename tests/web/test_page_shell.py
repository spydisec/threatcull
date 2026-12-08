# SPDX-License-Identifier: AGPL-3.0-only
"""The page shell: the Not found page, error roles and table headers."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.test_compiling import _setup
from threatcull.clock import utcnow
from threatcull.compiling import compile_outputs
from threatcull.store.db import open_database
from threatcull.store.runs import FetchCounts, finish_run, start_run


@pytest.mark.parametrize("path", ["/nope", "/sources/zzz/nothing"])
def test_an_unknown_page_is_an_html_not_found_page(
    client: TestClient, logged_in: str, path: str
) -> None:
    response = client.get(path)
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("text/html")
    assert "<title>Not found · ThreatCull</title>" in response.text
    assert 'aria-label="Main"' in response.text  # the sidebar
    assert 'href="/"' in response.text


def test_a_wrong_method_on_a_page_is_an_html_page(client: TestClient, logged_in: str) -> None:
    response = client.get("/logout")
    assert response.status_code == 405
    assert response.headers["content-type"].startswith("text/html")
    assert "allow" in response.headers


def test_an_unknown_page_when_logged_out_has_no_sidebar(client: TestClient) -> None:
    response = client.get("/nope")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("text/html")
    assert 'aria-label="Main"' not in response.text


def test_an_unknown_api_path_stays_json(client: TestClient, logged_in: str) -> None:
    response = client.get("/api/v1/nope")
    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}


@pytest.mark.parametrize(
    ("path", "params"),
    [("/lookup", {"q": "not an indicator!"})],
)
def test_page_errors_are_announced(
    client: TestClient, logged_in: str, path: str, params: dict[str, str]
) -> None:
    page = client.get(path, params=params).text
    errors = re.findall(r'<p class="error"[^>]*>', page)
    assert errors, page
    assert all('role="alert"' in tag for tag in errors)


def test_page_templates_announce_their_errors() -> None:
    templates = Path(__file__).parents[2] / "src/threatcull/web/templates"
    for path in templates.glob("*.html"):
        for tag in re.findall(r'<p class="error"[^>]*>', path.read_text()):
            assert 'role="alert"' in tag, (path.name, tag)


def test_action_columns_have_a_header_name() -> None:
    templates = Path(__file__).parents[2] / "src/threatcull/web/templates"
    for path in templates.glob("*.html"):
        text = path.read_text()
        assert '<th class="col-action"></th>' not in text, path.name
        assert '<th class="col-bar"></th>' not in text, path.name


def test_dashboard_prints_no_sign_before_zero(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        _setup(conn, utcnow())
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
        run_id = start_run(conn, "fetch", now=utcnow(), source_id="a")
        finish_run(conn, run_id, "ok", now=utcnow(), counts=FetchCounts(added=5, removed=0))
    finally:
        conn.close()
    page = client.get("/").text
    assert "+5 added" in page
    assert "-0 removed" not in page
    assert ">-0</td>" not in page
    assert ">0 removed<" in page
