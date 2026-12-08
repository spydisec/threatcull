# SPDX-License-Identifier: AGPL-3.0-only
"""Enabling a Source follows the same rules on every path: web, API, CLI and config import."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.cli import main
from threatcull.clock import utcnow
from threatcull.source_key import make_key
from threatcull.store.api_tokens import create_api_token
from threatcull.store.config import apply_config, parse_config
from threatcull.store.db import open_database
from threatcull.store.errors import PolicyError
from threatcull.store.source_keys import mark_needs_key, set_source_key
from threatcull.store.sources import (
    REMOVED_FROM_CATALOG_REASON,
    create_custom_source,
    get_source,
    set_enabled,
    sync_catalog,
)

KEPT = make_entry(id="kept-list", url="https://example.com/kept.txt")
DROPPED = make_entry(id="dropped-list", url="https://example.com/dropped.txt")


def _drop(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [KEPT, DROPPED])
    sync_catalog(conn, [KEPT])


def test_enabling_a_source_the_catalog_dropped_is_refused(conn: sqlite3.Connection) -> None:
    _drop(conn)
    with pytest.raises(PolicyError, match="no longer lists"):
        set_enabled(conn, "dropped-list", True)
    assert get_source(conn, "dropped-list").enabled is False


def test_disabling_a_dropped_source_keeps_its_reason(conn: sqlite3.Connection) -> None:
    _drop(conn)
    set_enabled(conn, "dropped-list", False)
    assert get_source(conn, "dropped-list").disabled_reason == REMOVED_FROM_CATALOG_REASON


def _waiting_for_key(conn: sqlite3.Connection) -> str:
    create_custom_source(
        conn,
        source_id="custom-keyed",
        name="Keyed feed",
        url="https://feeds.example/ips.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=False,
    )
    mark_needs_key(conn, "custom-keyed", "header", "Auth-Key")
    return "custom-keyed"


def test_a_source_waiting_for_its_key_cannot_be_enabled(conn: sqlite3.Connection) -> None:
    source_id = _waiting_for_key(conn)
    with pytest.raises(PolicyError, match="needs its key"):
        set_enabled(conn, source_id, True)
    assert get_source(conn, source_id).enabled is False


def test_a_source_can_be_enabled_once_its_key_is_added(conn: sqlite3.Connection) -> None:
    source_id = _waiting_for_key(conn)
    set_source_key(
        conn, source_id, make_key("header", "Auth-Key", "a-long-enough-key"), now=utcnow()
    )
    assert set_enabled(conn, source_id, True).enabled is True


def test_a_config_import_skips_enabling_a_dropped_source(conn: sqlite3.Connection) -> None:
    _drop(conn)
    text = b"threatcull_config: 1\ncatalog_sources:\n  dropped-list: true\n"
    result = apply_config(conn, parse_config(text), now=utcnow())
    assert get_source(conn, "dropped-list").enabled is False
    assert any("dropped-list" in line and "no longer lists" in line for line in result.skipped)


def test_the_cli_refuses_to_enable_a_source_waiting_for_its_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = ["--data-dir", str(tmp_path)]
    assert main([*data, "init"]) == 0
    conn = open_database(tmp_path)
    try:
        source_id = _waiting_for_key(conn)
    finally:
        conn.close()
    capsys.readouterr()
    assert main([*data, "sources", "enable", source_id]) == 1
    assert "needs its key" in capsys.readouterr().err


def test_the_api_answers_409_for_a_source_waiting_for_its_key(
    client: TestClient, admin: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        source_id = _waiting_for_key(conn)
        token = create_api_token(conn, "script", "admin", now=utcnow())
    finally:
        conn.close()
    response = client.post(
        f"/api/v1/sources/{source_id}",
        json={"enabled": True},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 409
    assert "needs its key" in response.json()["detail"]


def test_the_sources_page_offers_no_enable_until_the_key_is_added(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        source_id = _waiting_for_key(conn)
    finally:
        conn.close()
    page = client.get("/sources").text
    assert f'action="/sources/{source_id}/enable"' not in page


def test_sources_list_shows_a_source_waiting_for_its_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = ["--data-dir", str(tmp_path)]
    assert main([*data, "init"]) == 0
    conn = open_database(tmp_path)
    try:
        source_id = _waiting_for_key(conn)
        set_enabled(conn, source_id, False)  # a disable clears the reason, not the wait
    finally:
        conn.close()
    capsys.readouterr()
    assert main([*data, "sources", "list"]) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if source_id in x)
    assert "[needs key: header Auth-Key]" in line
