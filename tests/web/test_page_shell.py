# SPDX-License-Identifier: AGPL-3.0-only
"""The page shell: the Not found page."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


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
