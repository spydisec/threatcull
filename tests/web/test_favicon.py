# SPDX-License-Identifier: AGPL-3.0-only
"""The favicon: no 404 in the browser console on every page."""

from fastapi.testclient import TestClient


def test_favicon_is_served(client: TestClient) -> None:
    response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/svg+xml")
    assert 'rel="icon"' in client.get("/login").text
