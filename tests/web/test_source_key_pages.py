# SPDX-License-Identifier: AGPL-3.0-only
"""Keys for custom Sources (#116) on the Sources page and in the API."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.clock import utcnow
from threatcull.source_key import SourceKey, make_key
from threatcull.store.db import open_database
from threatcull.store.source_keys import get_source_key, set_source_key
from threatcull.store.sources import create_custom_source, sync_catalog

SECRET = "s3cr3t-key-0123456789abcdef"  # noqa: S105 (a test key)
URL = "https://feeds.example/list.txt"


def _add(client: TestClient, csrf: str, **extra: str) -> int:
    data = {"csrf": csrf, "name": "Keyed feed", "url": URL, "kind": "ip", **extra}
    status: int = client.post("/sources/custom", data=data, follow_redirects=False).status_code
    return status


def _key(tmp_path: Path, source_id: str = "custom-keyed-feed") -> SourceKey | None:
    conn = open_database(tmp_path)
    try:
        return get_source_key(conn, source_id)
    finally:
        conn.close()


def _seed_keyed(tmp_path: Path) -> None:
    conn = open_database(tmp_path)
    try:
        create_custom_source(
            conn,
            source_id="custom-keyed-feed",
            name="Keyed feed",
            url=URL,
            fmt="plain",
            kind="ip",
            category="malicious",
            enabled=True,
        )
        set_source_key(
            conn, "custom-keyed-feed", make_key("header", "Auth-Key", SECRET), now=utcnow()
        )
    finally:
        conn.close()


def test_the_add_form_saves_the_key_and_the_page_never_shows_it(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    status = _add(client, logged_in, key_send_as="header", key_name="Auth-Key", key_secret=SECRET)
    assert status == 303
    assert _key(tmp_path) == SourceKey("header", "Auth-Key", SECRET)
    page = client.get("/sources").text
    assert SECRET not in page
    assert "Key set: header Auth-Key, ends in cdef" in page


def test_the_add_form_without_a_key_adds_a_keyless_source(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    assert _add(client, logged_in, key_send_as="header") == 303
    assert _key(tmp_path) is None


def test_a_bad_key_adds_nothing_and_is_not_echoed(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    response = client.post(
        "/sources/custom",
        data={
            "csrf": logged_in,
            "name": "Keyed feed",
            "url": URL,
            "kind": "ip",
            "key_send_as": "header",
            "key_name": "Cookie",
            "key_secret": SECRET,
        },
    )
    assert response.status_code == 400
    assert "does not send a key in the Cookie header" in response.text
    assert SECRET not in response.text
    conn = open_database(tmp_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM sources WHERE custom = 1").fetchone()[0] == 0
    finally:
        conn.close()


def test_a_name_without_a_key_is_refused(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/sources/custom",
        data={
            "csrf": logged_in,
            "name": "X",
            "url": URL,
            "kind": "ip",
            "key_send_as": "header",
            "key_name": "Auth-Key",
        },
    )
    assert response.status_code == 400
    assert "Enter the key." in response.text


def test_a_key_with_a_line_break_is_refused(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed_keyed(tmp_path)
    response = client.post(
        "/sources/custom-keyed-feed/key",
        data={"csrf": logged_in, "send_as": "header", "name": "Auth-Key", "secret": "a\r\nb"},
    )
    assert response.status_code == 400
    assert "control characters" in response.text
    assert _key(tmp_path) == SourceKey("header", "Auth-Key", SECRET)


def test_the_operator_replaces_and_removes_a_key(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed_keyed(tmp_path)
    response = client.post(
        "/sources/custom-keyed-feed/key",
        data={"csrf": logged_in, "send_as": "query", "name": "apikey", "secret": "new-key-123"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert _key(tmp_path) == SourceKey("query", "apikey", "new-key-123")
    page = client.get("/sources").text
    assert "Key set: query parameter apikey" in page
    assert "new-key-123" not in page
    response = client.post(
        "/sources/custom-keyed-feed/key/remove",
        data={"csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert _key(tmp_path) is None
    response = client.post(
        "/sources/custom-keyed-feed/key/remove", data={"csrf": logged_in, "confirm": "true"}
    )
    assert response.status_code == 404


def test_a_catalog_source_takes_no_key_from_the_web(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        sync_catalog(conn, [make_entry(id="cat-a")])
    finally:
        conn.close()
    response = client.post(
        "/sources/cat-a/key",
        data={"csrf": logged_in, "send_as": "header", "name": "Auth-Key", "secret": SECRET},
    )
    assert response.status_code == 400
    assert "only custom Sources take a key" in response.text
    assert SECRET not in response.text


def test_setting_a_key_needs_the_csrf_token(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed_keyed(tmp_path)
    response = client.post(
        "/sources/custom-keyed-feed/key",
        data={"send_as": "header", "name": "Auth-Key", "secret": "attacker"},
    )
    assert response.status_code in (400, 403)
    assert _key(tmp_path) == SourceKey("header", "Auth-Key", SECRET)


def test_the_api_says_how_a_key_is_sent_and_never_returns_it(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed_keyed(tmp_path)
    response = client.get("/api/v1/sources")
    assert SECRET not in response.text
    (source,) = [s for s in response.json() if s["id"] == "custom-keyed-feed"]
    assert source["key"] == {"send_as": "header", "name": "Auth-Key"}
    assert source["url"] == URL
    response = client.post(
        "/api/v1/sources/custom-keyed-feed",
        json={"enabled": False},
        headers={"X-CSRF-Token": logged_in},
    )
    assert response.status_code == 200, response.text
    assert response.json()["key"] == {"send_as": "header", "name": "Auth-Key"}
    assert SECRET not in response.text


def test_the_settings_export_leaves_the_key_out(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed_keyed(tmp_path)
    response = client.get("/settings/export")
    assert response.status_code == 200
    assert "custom-keyed-feed" in response.text
    assert SECRET not in response.text


def test_a_key_on_a_plain_http_source_is_saved_with_a_warning(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    response = client.post(
        "/sources/custom",
        data={
            "csrf": logged_in,
            "name": "Plain feed",
            "url": "http://feeds.example/list.txt",
            "kind": "ip",
            "key_send_as": "header",
            "key_name": "Auth-Key",
            "key_secret": SECRET,
        },
    )
    assert response.status_code == 200  # followed the redirect to /sources
    assert "the key travels unencrypted" in response.text
    assert "This Source uses http://, so the key travels unencrypted" in response.text
    assert SECRET not in response.text
    assert _key(tmp_path, "custom-plain-feed") == SourceKey("header", "Auth-Key", SECRET)
    response = client.post(
        "/sources/custom-plain-feed/key",
        data={"csrf": logged_in, "send_as": "query", "name": "k", "secret": "other-key"},
    )
    assert "the key travels unencrypted" in response.text
