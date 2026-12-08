# SPDX-License-Identifier: AGPL-3.0-only
"""Sources page fixes from the UI audit: rows, the key form, the add form and the Catalog card."""

from __future__ import annotations

import io
import re
from pathlib import Path

from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.clock import utcnow
from threatcull.source_key import make_key
from threatcull.store.db import open_database
from threatcull.store.source_keys import get_source_key, mark_needs_key, set_source_key
from threatcull.store.sources import create_custom_source, get_source, sync_catalog

SECRET = "s3cr3t-key-0123456789abcdef"  # noqa: S105 (a test key)
KEPT = make_entry(id="kept-list", url="https://example.com/kept.txt")
DROPPED = make_entry(id="dropped-list", url="https://example.com/dropped.txt")
_HX = {"HX-Request": "true"}


def _custom(tmp_path: Path, source_id: str = "custom-feed", *, enabled: bool = True) -> None:
    conn = open_database(tmp_path)
    try:
        create_custom_source(
            conn,
            source_id=source_id,
            name="Custom feed",
            url="https://feeds.example/list.txt",
            fmt="plain",
            kind="ip",
            category="malicious",
            enabled=enabled,
        )
    finally:
        conn.close()


def _row(page: str, source_id: str) -> str:
    start = page.index(f'<tr id="source-row-{source_id}"')
    return page[start : page.index("</tr>", start)]


def _drop_from_catalog(tmp_path: Path) -> None:
    conn = open_database(tmp_path)
    try:
        sync_catalog(conn, [KEPT, DROPPED])
        sync_catalog(conn, [KEPT])
    finally:
        conn.close()


# ---- a Source the Catalog dropped --------------------------------------------------------


def test_a_source_the_catalog_dropped_offers_no_enable(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _drop_from_catalog(tmp_path)
    row = _row(client.get("/sources").text, "dropped-list")
    assert "Removed from the Catalog" in row
    assert "/sources/dropped-list/enable" not in row
    assert "add it as your own list" in row


def test_enabling_a_source_the_catalog_dropped_is_refused(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _drop_from_catalog(tmp_path)
    response = client.post(
        "/sources/dropped-list/enable", data={"csrf": logged_in}, follow_redirects=False
    )
    assert response.status_code == 409
    assert "no longer lists" in response.text
    hx = client.post("/sources/dropped-list/enable", data={"csrf": logged_in}, headers=_HX)
    assert hx.status_code == 200
    assert 'role="alert"' in hx.text
    conn = open_database(tmp_path)
    try:
        assert get_source(conn, "dropped-list").enabled is False
    finally:
        conn.close()


def test_disabling_a_dropped_source_keeps_it_from_being_enabled(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _drop_from_catalog(tmp_path)
    client.post("/sources/dropped-list/disable", data={"csrf": logged_in})
    response = client.post(
        "/sources/dropped-list/enable", data={"csrf": logged_in}, follow_redirects=False
    )
    assert response.status_code == 409
    conn = open_database(tmp_path)
    try:
        assert get_source(conn, "dropped-list").enabled is False
    finally:
        conn.close()


# ---- keys --------------------------------------------------------------------------------


def test_saving_the_key_of_a_disabled_source_says_it_is_still_disabled(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path, enabled=False)
    conn = open_database(tmp_path)
    try:
        mark_needs_key(conn, "custom-feed", "query", "apikey")
    finally:
        conn.close()
    response = client.post(
        "/sources/custom-feed/key",
        data={"csrf": logged_in, "send_as": "query", "name": "apikey", "secret": SECRET},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/sources#source-row-custom-feed"
    page = client.get("/sources").text
    assert "The Source is still disabled: click Enable to fetch it." in page
    assert "The next Fetch sends it" not in page


def test_a_source_waiting_for_a_key_prefills_how_it_is_sent(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path, enabled=False)
    conn = open_database(tmp_path)
    try:
        mark_needs_key(conn, "custom-feed", "query", "apikey")
    finally:
        conn.close()
    row = _row(client.get("/sources").text, "custom-feed")
    assert '<option value="query" selected>' in row
    assert 'value="apikey"' in row
    assert "Needs a key: query parameter apikey" in row
    assert "add it on the Sources page" not in row


def test_a_keyless_custom_source_shows_a_quiet_no_key(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path)
    row = _row(client.get("/sources").text, "custom-feed")
    assert "<summary>No key</summary>" in row
    assert "Add a key" not in row


def test_a_key_error_shows_in_its_row_with_the_name_kept(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path)
    response = client.post(
        "/sources/custom-feed/key",
        data={"csrf": logged_in, "send_as": "header", "name": "Bad Name:", "secret": SECRET},
    )
    assert response.status_code == 400
    row = _row(response.text, "custom-feed")
    assert '<details class="advanced key-details" open>' in row
    assert 'role="alert"' in row
    assert "not a valid header name" in row
    assert 'value="Bad Name:"' in row
    assert SECRET not in response.text


def test_the_page_level_error_is_announced(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/sources/no-such/key/remove", data={"csrf": logged_in, "confirm": "true"}
    )
    assert response.status_code == 404
    assert '<p class="error" role="alert"' in response.text


def test_removing_a_key_needs_the_confirm_box(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path)
    conn = open_database(tmp_path)
    try:
        set_source_key(conn, "custom-feed", make_key("header", "Auth-Key", SECRET), now=utcnow())
    finally:
        conn.close()
    row = _row(client.get("/sources").text, "custom-feed")
    assert re.search(r'<input type="checkbox" name="confirm" value="true" required>', row)
    refused = client.post("/sources/custom-feed/key/remove", data={"csrf": logged_in})
    assert refused.status_code == 400
    assert "Tick the confirm box" in refused.text
    conn = open_database(tmp_path)
    try:
        assert get_source_key(conn, "custom-feed") is not None
    finally:
        conn.close()
    removed = client.post(
        "/sources/custom-feed/key/remove",
        data={"csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert removed.headers["location"] == "/sources#source-row-custom-feed"
    page = client.get("/sources").text
    assert "It stays enabled, so the next Fetch goes out without a key." in page


# ---- the add form ------------------------------------------------------------------------


def test_a_refused_custom_source_keeps_what_was_typed(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/sources/custom",
        data={
            "csrf": logged_in,
            "name": "My test list",
            "url": "ftp://example.invalid/list.txt",
            "role": "allowlist",
            "kind": "domain",
            "key_name": "apikey",
            "key_send_as": "query",
            "key_secret": SECRET,
        },
    )
    assert response.status_code == 400
    page = response.text
    assert 'value="My test list"' in page
    assert 'value="ftp://example.invalid/list.txt"' in page
    assert '<option value="allowlist" selected>' in page
    assert '<option value="domain" selected>' in page
    assert 'value="apikey"' in page
    assert SECRET not in page
    assert re.search(r'<p class="error" role="alert" tabindex="-1" autofocus>Custom Source', page)


def test_a_bad_id_opens_advanced_and_reads_plainly(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/sources/custom",
        data={
            "csrf": logged_in,
            "name": "My list",
            "url": "https://example.com/a.txt",
            "kind": "ip",
            "id": "My_ID",
        },
    )
    assert response.status_code == 400
    assert '<details class="advanced" open>' in response.text
    assert "Value error" not in response.text
    assert "Id: ids " in response.text
    assert 'value="My_ID"' in response.text


# ---- copy ---------------------------------------------------------------------------------


def test_adding_an_allowlist_source_reads_correctly(client: TestClient, logged_in: str) -> None:
    client.post(
        "/sources/custom",
        data={
            "csrf": logged_in,
            "name": "My allow",
            "url": "https://example.com/a.txt",
            "kind": "ip",
            "role": "allowlist",
        },
        follow_redirects=False,
    )
    page = client.get("/sources").text
    assert "Added My allow as an Allowlist Source." in page
    assert "click Run now" not in page
    assert '<a href="/runs">Run now</a>' in page


def test_the_last_fetch_time_is_labelled(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path)
    conn = open_database(tmp_path)
    try:
        conn.execute(
            "UPDATE sources SET last_success_at = ? WHERE id = 'custom-feed'",
            ("2026-12-08T10:08:00+00:00",),
        )
    finally:
        conn.close()
    row = _row(client.get("/sources").text, "custom-feed")
    assert re.search(r"Last fetched <time [^>]*>2026-12-08", row)


# ---- the Catalog card ---------------------------------------------------------------------


def test_a_catalog_error_takes_focus(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/sources/catalog/upload",
        data={"csrf": logged_in},
        files={"file": ("catalog.yaml", io.BytesIO(b"sources: [\n  - id: a\n  bad: : x\n"))},
    )
    assert response.status_code == 400
    match = re.search(
        r'<p class="error" role="alert" tabindex="-1" autofocus>([^<]*)</p>', response.text
    )
    assert match is not None
    assert "line " in match.group(1)
    assert "^" not in match.group(1)


# ---- htmx --------------------------------------------------------------------------------


def test_the_toggle_button_keeps_its_id_across_the_swap(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path)
    row = client.post("/sources/custom-feed/disable", data={"csrf": logged_in}, headers=_HX).text
    assert 'id="source-toggle-custom-feed"' in row
    assert 'id="source-toggle-custom-feed"' in _row(client.get("/sources").text, "custom-feed")


def test_rows_carry_their_search_text_without_the_key_form(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _custom(tmp_path)
    row = _row(client.get("/sources").text, "custom-feed")
    search = re.search(r'data-search="([^"]*)"', row)
    assert search is not None
    assert "custom-feed" in search.group(1)
    assert "query" not in search.group(1).lower()
