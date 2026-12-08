# SPDX-License-Identifier: AGPL-3.0-only
"""The login page and the page a stale form gets."""

import re

from fastapi.testclient import TestClient

from tests.web.conftest import ADMIN_USER, csrf_from

USERNAME_FIELD = re.compile(r'<input id="username"[^>]*>', re.S)
PASSWORD_FIELD = re.compile(r'<input id="password"[^>]*>', re.S)


def test_failed_login_focuses_the_password(client: TestClient, admin: str) -> None:
    token = csrf_from(client.get("/login").text)
    page = client.post(
        "/login", data={"username": ADMIN_USER, "password": "wrong password", "csrf": token}
    ).text
    username = USERNAME_FIELD.search(page)
    password = PASSWORD_FIELD.search(page)
    assert username is not None
    assert password is not None
    assert "autofocus" not in username.group(0)
    assert "autofocus" in password.group(0)
    first = USERNAME_FIELD.search(client.get("/login").text)
    assert first is not None
    assert "autofocus" in first.group(0)


def test_csrf_failure_without_a_session_asks_to_log_in(client: TestClient) -> None:
    response = client.post("/runs/now", data={"csrf": "stale"}, follow_redirects=False)
    assert response.status_code == 403
    assert "Session expired" in response.text
    assert 'href="/login"' in response.text
    assert "Form expired" not in response.text


def test_csrf_failure_with_a_session_keeps_the_form_copy(
    client: TestClient, logged_in: str
) -> None:
    response = client.post("/runs/now", data={"csrf": "stale"}, follow_redirects=False)
    assert response.status_code == 403
    assert "Form expired" in response.text
