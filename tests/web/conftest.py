# SPDX-License-Identifier: AGPL-3.0-only
import re
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from threatcull.clock import utcnow
from threatcull.store.db import open_database
from threatcull.store.users import create_user
from threatcull.web.app import create_app
from threatcull.web.services import WebServices, app_services, install_services

ADMIN_USER = "admin"
ADMIN_PASSWORD = "correct horse battery"  # noqa: S105 - test-only credential

_CSRF_FIELD = re.compile(r'name="csrf" value="([^"]+)"')


def csrf_from(html: str) -> str:
    """Pull the hidden ``csrf`` form field out of a rendered page."""
    match = _CSRF_FIELD.search(html)
    assert match is not None, "no csrf field in page"
    return match.group(1)


def services_of(client: TestClient) -> WebServices:
    """The ``WebServices`` of the app behind ``client``."""
    assert isinstance(client.app, FastAPI)
    return app_services(client.app)


def replace_services(app: FastAPI | TestClient, **changes: Any) -> None:
    """Install a copy of the app's ``WebServices`` with ``changes`` (fakes for tests)."""
    target = app.app if isinstance(app, TestClient) else app
    assert isinstance(target, FastAPI)
    install_services(target, replace(app_services(target), **changes))


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    app = create_app(tmp_path, start_scheduler=False)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def admin(tmp_path: Path) -> str:
    """Create the ``admin`` user in the test data dir; returns the username."""
    conn = open_database(tmp_path)
    try:
        create_user(conn, ADMIN_USER, ADMIN_PASSWORD, now=utcnow())
    finally:
        conn.close()
    return ADMIN_USER


def login(client: TestClient, username: str = ADMIN_USER, password: str = ADMIN_PASSWORD) -> str:
    """Log ``client`` in; returns the post-login CSRF token."""
    token = csrf_from(client.get("/login").text)
    response = client.post(
        "/login",
        data={"username": username, "password": password, "csrf": token},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text
    return csrf_from(client.get("/").text)


@pytest.fixture
def logged_in(client: TestClient, admin: str) -> str:
    """Log the shared ``client`` in as ``admin``; returns its CSRF token."""
    return login(client)
