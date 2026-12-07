# SPDX-License-Identifier: AGPL-3.0-only
"""Follow-ups to Source keys from the review of 2.9.0 (#222)."""

from __future__ import annotations

import io
import logging
import sqlite3
from pathlib import Path

import httpx
import pytest

from tests.factories import make_entry
from threatcull.cli import main
from threatcull.clock import utcnow
from threatcull.fetcher import HttpFetcher
from threatcull.fetching import fetch_source
from threatcull.source_key import make_key
from threatcull.store.config import apply_config, dump_config, parse_config
from threatcull.store.db import open_database
from threatcull.store.source_keys import remove_source_key, set_source_key
from threatcull.store.sources import (
    REMOVED_FROM_CATALOG_REASON,
    create_custom_source,
    get_source,
    list_sources,
    sync_catalog,
    update_custom_source,
)

SECRET = "s3cr3t-key-0123456789abcdef"  # noqa: S105 (a test key)
URL = "https://feeds.example/list.txt"


def _custom(conn: sqlite3.Connection, url: str = URL) -> str:
    create_custom_source(
        conn,
        source_id="custom-keyed",
        name="Keyed feed",
        url=url,
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=True,
    )
    return "custom-keyed"


def _fetcher(handle: httpx.MockTransport) -> HttpFetcher:
    client = httpx.Client(transport=handle, follow_redirects=True)
    return HttpFetcher(client, retry_delays=(), sleep=lambda _: None)


# ---- the Catalog ---------------------------------------------------------------------------


def test_a_dropped_source_the_operator_had_disabled_says_it_left_the_catalog(
    conn: sqlite3.Connection,
) -> None:
    sync_catalog(conn, [make_entry(id="gone-list")])
    assert get_source(conn, "gone-list").enabled is False
    sync_catalog(conn, [])
    source = get_source(conn, "gone-list")
    assert (source.enabled, source.disabled_reason) == (False, REMOVED_FROM_CATALOG_REASON)


# ---- the CLI ------------------------------------------------------------------------------


def test_cli_refuses_an_empty_header_name_when_adding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("getpass.getpass", lambda _prompt: SECRET)
    code = main(
        [
            "--data-dir", str(tmp_path), "sources", "add-custom", "--id", "custom-empty",
            "--name", "Empty", "--url", URL, "--format", "plain", "--kind", "ip",
            "--category", "malicious", "--key-header", "",
        ]
    )  # fmt: skip
    assert code != 0
    conn = open_database(tmp_path)
    try:
        assert all(s.id != "custom-empty" for s in list_sources(conn))
    finally:
        conn.close()


def test_cli_refuses_an_empty_header_name_when_setting_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    conn = open_database(tmp_path)
    try:
        _custom(conn)
    finally:
        conn.close()
    monkeypatch.setattr("sys.stdin", io.StringIO(SECRET + "\n"))
    code = main(
        ["--data-dir", str(tmp_path), "sources", "set-key", "custom-keyed",
         "--header", "", "--key-stdin"]
    )  # fmt: skip
    assert code != 0
    assert "Traceback" not in capsys.readouterr().err


# ---- the configuration import ---------------------------------------------------------------


def test_the_recovery_command_names_how_the_key_is_sent(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    _custom(conn)
    set_source_key(conn, "custom-keyed", make_key("header", "Auth-Key", SECRET), now=utcnow())
    text = dump_config(conn, now=utcnow()).encode()
    (tmp_path / "other").mkdir()
    fresh = open_database(tmp_path / "other")
    try:
        result = apply_config(fresh, parse_config(text), now=utcnow())
    finally:
        fresh.close()
    assert any(
        "threatcull sources set-key custom-keyed --header Auth-Key" in line
        for line in result.skipped
    )


# ---- the key and the HTTP validators ------------------------------------------------------


def _validators(conn: sqlite3.Connection) -> tuple[str | None, str | None]:
    source = get_source(conn, "custom-keyed")
    return source.etag, source.last_modified


def _remember_validators(conn: sqlite3.Connection) -> None:
    conn.execute(
        "UPDATE sources SET etag = '\"r1\"', last_modified = 'Mon' WHERE id = 'custom-keyed'"
    )


def test_a_new_or_removed_key_forgets_the_http_validators(conn: sqlite3.Connection) -> None:
    _custom(conn)
    _remember_validators(conn)
    set_source_key(conn, "custom-keyed", make_key("query", "key", SECRET), now=utcnow())
    assert _validators(conn) == (None, None)
    _remember_validators(conn)
    set_source_key(conn, "custom-keyed", make_key("query", "key", SECRET + "x"), now=utcnow())
    assert _validators(conn) == (None, None)
    _remember_validators(conn)
    assert remove_source_key(conn, "custom-keyed") is True
    assert _validators(conn) == (None, None)
    _remember_validators(conn)
    assert remove_source_key(conn, "custom-keyed") is False
    assert _validators(conn) == ('"r1"', "Mon")


# ---- the Fetch ------------------------------------------------------------------------------


def test_a_fetch_never_pairs_a_key_with_the_url_it_was_not_set_for(
    conn: sqlite3.Connection,
) -> None:
    _custom(conn)
    set_source_key(conn, "custom-keyed", make_key("header", "Auth-Key", SECRET), now=utcnow())
    loaded = get_source(conn, "custom-keyed")  # a batch Fetch loaded it before the change
    remove_source_key(conn, "custom-keyed")
    update_custom_source(
        conn,
        source_id="custom-keyed",
        name="Keyed feed",
        url="https://other.example/list.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
    )
    set_source_key(conn, "custom-keyed", make_key("header", "Auth-Key", SECRET), now=utcnow())
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="45.9.20.1\n")

    fetch_source(conn, loaded, _fetcher(httpx.MockTransport(handle)), now=utcnow())
    assert [str(r.url) for r in seen] == [URL]
    assert "Auth-Key" not in seen[0].headers


def test_a_keyed_download_sends_no_cookie_and_keeps_none(conn: sqlite3.Connection) -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/list.txt":
            return httpx.Response(
                302,
                headers={"Location": "http://feeds.example/real.txt", "Set-Cookie": "s=abc"},
            )
        return httpx.Response(200, text="45.9.20.1\n")

    fetcher = _fetcher(httpx.MockTransport(handle))
    fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))
    assert [r.headers.get("Cookie") for r in seen] == [None, None]
    fetcher("https://other.example/x.txt", etag=None, last_modified=None)
    assert seen[-1].headers.get("Cookie") is None


def test_a_keyed_download_logs_only_the_origin(caplog: pytest.LogCaptureFixture) -> None:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/list.txt":
            return httpx.Response(302, headers={"Location": f"/dl/{SECRET}"})
        return httpx.Response(200, text="45.9.20.1\n")

    fetcher = _fetcher(httpx.MockTransport(handle))
    with caplog.at_level(logging.INFO, logger="httpx"):
        fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))
    assert "https://feeds.example" in caplog.text
    assert SECRET not in caplog.text
