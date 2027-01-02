# SPDX-License-Identifier: AGPL-3.0-only
"""A running ThreatCull with sample data, and a real browser logged in to it.

``THREATCULL_BROWSER`` picks the engine: chromium (default), firefox or webkit.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import uvicorn
from argon2 import PasswordHasher
from playwright.sync_api import Browser, BrowserContext, Page, StorageState, sync_playwright

from tests.factories import make_entry
from tests.web.conftest import ADMIN_PASSWORD, ADMIN_USER
from threatcull.clock import utcnow
from threatcull.store import users
from threatcull.store.allowlist import add_entry
from threatcull.store.db import open_database
from threatcull.store.outputs import ensure_default_outputs
from threatcull.store.sources import sync_catalog
from threatcull.store.users import create_user
from threatcull.web.app import create_app
from threatcull.web.jobs import PipelineRunner

ENGINE = os.environ.get("THREATCULL_BROWSER", "chromium")
LONG_NAME = "A list whose publisher gave it a remarkably long name (reported by 3+ other lists)"

NewPage = Callable[..., Page]


def _seed(data_dir: Path) -> None:
    feeds = data_dir / "feeds"
    feeds.mkdir()
    ips = [f"45.9.20.{n}" for n in range(1, 41)]
    domains = [f"ads{n}.example-tracker.com" for n in range(1, 31)]
    lists = {
        "ip-one": ("IP list one", "ip", ips),
        "ip-two": (LONG_NAME, "ip", ips[:10]),
        "dom-one": ("Domain list", "domain", [*domains, "a" * 60 + ".example-tracker.com"]),
        "off": ("Disabled list", "ip", ips[:3]),
    }
    entries = []
    for source_id, (name, kind, values) in lists.items():
        path = feeds / f"{source_id}.txt"
        path.write_text("\n".join(values) + "\n", encoding="utf-8")
        entries.append(
            make_entry(
                id=source_id,
                name=name,
                kind=kind,
                url=path.as_uri(),
                default_enabled=source_id != "off",
            )
        )
    conn = open_database(data_dir)
    try:
        create_user(conn, ADMIN_USER, ADMIN_PASSWORD, now=utcnow())
        sync_catalog(conn, entries)
        ensure_default_outputs(conn)
        add_entry(conn, "45.9.20.5", "office printer", now=utcnow())
    finally:
        conn.close()
    # The 24-hour trend needs two Compiles, the 30-day one Compiles on two days.
    for days_ago in (2, 0, 0):
        result = PipelineRunner(data_dir).run()
        assert result.status == "ok", result
        if days_ago:
            _move_runs_back(data_dir, timedelta(days=days_ago))


def _move_runs_back(data_dir: Path, by: timedelta) -> None:
    conn = open_database(data_dir)
    try:
        for row in conn.execute("SELECT id, started_at FROM runs").fetchall():
            earlier = (datetime.fromisoformat(row["started_at"]) - by).isoformat()
            conn.execute("UPDATE runs SET started_at = ? WHERE id = ?", (earlier, row["id"]))
        conn.commit()
    finally:
        conn.close()


@pytest.fixture(scope="session")
def _one_password_hasher() -> Iterator[None]:
    """The cheap hasher of ``tests/conftest.py`` for the whole session. With the real one
    here, the first login inside a test would rehash the password and end ``session``."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(users, "_HASHER", PasswordHasher(time_cost=1, memory_cost=1024))
        yield


@pytest.fixture(scope="session")
def site(_one_password_hasher: None, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The address of a server with sample data."""
    data_dir = tmp_path_factory.mktemp("site")
    _seed(data_dir)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    app = create_app(data_dir, start_scheduler=False)
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        assert thread.is_alive(), "the server stopped"
        assert time.monotonic() < deadline, "the server did not start"
        time.sleep(0.05)
    yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    server.should_exit = True
    thread.join(10)


@pytest.fixture(scope="session")
def browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        launched = getattr(playwright, ENGINE).launch()
        yield launched
        launched.close()


def log_in(page: Page) -> None:
    page.goto("/login")
    page.get_by_label("Username").fill(ADMIN_USER)
    page.get_by_label("Password").fill(ADMIN_PASSWORD)
    page.keyboard.press("Enter")
    page.wait_for_url("**/")


@pytest.fixture(scope="session")
def session(browser: Browser, site: str) -> StorageState:
    """One login for every test: the login form limits how often anyone can try."""
    context = browser.new_context(base_url=site)
    log_in(context.new_page())
    state = context.storage_state()
    context.close()
    return state


@pytest.fixture
def new_page(browser: Browser, site: str, session: StorageState) -> Iterator[NewPage]:
    """Opens a logged-in page. The test fails if the page logged an error."""
    contexts: list[BrowserContext] = []
    errors: list[str] = []

    def open_page(
        *, width: int = 1440, scheme: str = "light", scripts: bool = True, logged_in: bool = True
    ) -> Page:
        context = browser.new_context(
            base_url=site,
            viewport={"width": width, "height": 844 if width < 600 else 900},
            color_scheme="dark" if scheme == "dark" else "light",
            java_script_enabled=scripts,
            storage_state=session if logged_in else None,
        )
        context.set_default_timeout(10_000)
        contexts.append(context)
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.on(
            "console",
            lambda message: errors.append(message.text) if message.type == "error" else None,
        )
        return page

    yield open_page
    for context in contexts:
        context.close()
    assert errors == []
