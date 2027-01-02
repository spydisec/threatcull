# SPDX-License-Identifier: AGPL-3.0-only
"""Run now / force Compile from the UI: single-flight, PRG flash messages."""

import re
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from tests.web.conftest import replace_services, services_of
from threatcull.fetcher import FetchResult
from threatcull.source_key import SourceKey
from threatcull.store.db import open_database
from threatcull.store.outputs import ensure_default_outputs
from threatcull.store.sources import sync_catalog
from threatcull.store.users import set_password
from threatcull.web.jobs import PipelineRunner, RunResult

WAIT = 10.0


class BlockingFetcher:
    def __init__(self) -> None:
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(
        self, url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        self.entered.set()
        self.release.wait(WAIT)
        return FetchResult("ok", "45.9.20.1\n")


@pytest.fixture
def fake(client: TestClient, tmp_path: Path) -> Iterator[BlockingFetcher]:
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [make_entry(id="a", url="https://a.example/1", default_enabled=True, name="Source A")],
        )
        ensure_default_outputs(conn)
    finally:
        conn.close()
    fetcher = BlockingFetcher()
    runner = PipelineRunner(tmp_path, fetcher_factory=lambda: fetcher)
    replace_services(client, runner=runner)
    yield fetcher
    fetcher.release.set()
    assert runner.wait(WAIT)


def _runner(client: TestClient) -> PipelineRunner:
    runner = services_of(client).runner
    assert isinstance(runner, PipelineRunner)
    return runner


def test_create_app_builds_one_runner(client: TestClient) -> None:
    assert isinstance(services_of(client).runner, PipelineRunner)


def test_run_now_twice_reports_already_running(
    client: TestClient, logged_in: str, fake: BlockingFetcher
) -> None:
    first = client.post("/runs/now", data={"csrf": logged_in}, follow_redirects=False)
    assert first.status_code == 303
    assert first.headers["location"] == "/runs"
    assert "Run started" in client.get("/runs").text
    assert fake.entered.wait(WAIT)

    second = client.post("/runs/now", data={"csrf": logged_in}, follow_redirects=False)
    assert second.status_code == 303
    page = client.get("/runs").text
    assert "A run is already in progress" in page
    assert "Run started" not in page  # the flash is one-shot
    # A warning, not the blue info box "Run started." uses.
    assert '<p class="flash flash-warn" role="status">A run is already in progress.' in page

    # While running the dashboard shows it, and the status fragment keeps polling.
    assert "Running" in client.get("/").text
    fragment = client.get("/partials/status").text
    assert "Running" in fragment
    assert 'hx-trigger="every 3s"' in fragment

    fake.release.set()
    assert _runner(client).wait(WAIT)
    assert _runner(client).last_result is not None
    assert _runner(client).last_result.status == "ok"  # type: ignore[union-attr]
    idle = client.get("/partials/status").text
    # Idle polls slowly, so a scheduled run that starts later still shows up.
    assert 'hx-trigger="every 20s"' in idle
    assert "Running" not in idle
    assert "A run is already in progress" not in client.get("/runs").text


def test_run_now_needs_csrf(client: TestClient, logged_in: str, fake: BlockingFetcher) -> None:
    response = client.post("/runs/now", data={"csrf": "stale"}, follow_redirects=False)
    assert response.status_code == 403
    assert not _runner(client).is_running()
    assert not fake.entered.is_set()


def test_run_now_needs_login(client: TestClient, fake: BlockingFetcher) -> None:
    response = client.post("/runs/now", follow_redirects=False)
    assert response.status_code in (303, 403)
    assert not _runner(client).is_running()


def test_status_fragment_logged_out_is_a_small_expired_notice(client: TestClient) -> None:
    """Never the login page swapped into the dashboard; 286 tells htmx to stop polling."""
    response = client.get("/partials/status", follow_redirects=False)
    assert response.status_code == 286
    assert "Session expired" in response.text
    assert "reload" in response.text.lower()
    assert "<html" not in response.text
    assert "password" not in response.text.lower()
    assert "hx-get" not in response.text


def test_status_fragment_after_a_password_change_is_the_expired_notice(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        set_password(conn, "admin", "another long passphrase")
    finally:
        conn.close()
    response = client.get("/partials/status", follow_redirects=False)
    assert response.status_code == 286
    assert "Session expired" in response.text


def test_force_compile_requires_the_confirm_checkbox(
    client: TestClient, logged_in: str, fake: BlockingFetcher
) -> None:
    response = client.post("/runs/compile-force", data={"csrf": logged_in})
    assert response.status_code == 400
    assert "confirm" in response.text.lower()
    assert _runner(client).last_result is None

    done = client.post(
        "/runs/compile-force",
        data={"csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert done.status_code == 303
    assert "Forced Compile started" in client.get("/runs").text
    assert _runner(client).wait(WAIT)
    result = _runner(client).last_result
    assert result is not None
    assert result.status == "ok"
    assert not fake.entered.is_set()  # Compile only: no Fetch


def test_force_compile_while_running_reports_already_running(
    client: TestClient, logged_in: str, fake: BlockingFetcher
) -> None:
    client.post("/runs/now", data={"csrf": logged_in}, follow_redirects=False)
    assert fake.entered.wait(WAIT)
    forced = client.post(
        "/runs/compile-force",
        data={"csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert forced.status_code == 303
    assert "A run is already in progress" in client.get("/runs").text


def test_force_compile_with_a_stale_csrf_token_changes_nothing(
    client: TestClient, logged_in: str, fake: BlockingFetcher
) -> None:
    response = client.post(
        "/runs/compile-force",
        data={"csrf": "stale", "confirm": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert _runner(client).last_result is None
    assert not fake.entered.is_set()
    conn = open_database(services_of(client).data_dir)
    try:
        count = conn.execute("SELECT COUNT(*) FROM runs WHERE type = 'compile'").fetchone()[0]
    finally:
        conn.close()
    assert count == 0


def test_force_compile_returns_before_the_compile_finishes(
    client: TestClient, logged_in: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # #57: the request used to wait for the whole Compile, so the page hung.
    runner = _runner(client)
    entered, release = threading.Event(), threading.Event()
    original = runner._run_locked

    def slow(*, fetch: bool, force: bool) -> RunResult:
        entered.set()
        assert release.wait(WAIT)
        return original(fetch=fetch, force=force)

    monkeypatch.setattr(runner, "_run_locked", slow)
    try:
        response = client.post(
            "/runs/compile-force",
            data={"csrf": logged_in, "confirm": "true"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert entered.wait(WAIT)
        assert runner.is_running()  # still compiling after the redirect came back
    finally:
        release.set()
    assert runner.wait(WAIT)
    assert runner.last_result is not None
    assert runner.last_result.status == "ok"


def test_status_names_the_source_being_fetched_and_the_trigger(
    client: TestClient, logged_in: str, fake: BlockingFetcher
) -> None:
    # #58: the status says which step runs, for how long, and what started it.
    client.post("/runs/now", data={"csrf": logged_in}, follow_redirects=False)
    assert fake.entered.wait(WAIT)
    try:
        fragment = client.get("/partials/status").text
        assert "Fetching <strong>" in fragment
        assert "(1 of " in fragment
        assert re.search(r'<progress value="1" max="\d+" aria-label="Sources fetched">', fragment)
        assert "started by Run now" in fragment
    finally:
        fake.release.set()
    assert _runner(client).wait(WAIT)


def test_status_lists_outputs_not_published_yet(
    client: TestClient, logged_in: str, fake: BlockingFetcher
) -> None:  # ``fake`` creates the default Outputs
    fragment = client.get("/partials/status").text
    assert "Not published yet:" in fragment
    assert "answer 404 until then" in fragment
