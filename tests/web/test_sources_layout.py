# SPDX-License-Identifier: AGPL-3.0-only
"""The order of the Sources and Allowlist pages, and what starts folded."""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from tests.factories import make_entry
from threatcull.clock import ts, utcnow
from threatcull.store.db import open_database
from threatcull.store.source_keys import mark_needs_key
from threatcull.store.source_pairs import answer_pair
from threatcull.store.sources import create_custom_source, sync_catalog


def _seed(tmp_path: Path, enabled: tuple[str, ...], disabled: tuple[str, ...] = ()) -> None:
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                make_entry(id=name, name=name, url=f"https://{name}.example/", default_enabled=on)
                for names, on in ((enabled, True), (disabled, False))
                for name in names
            ],
        )
    finally:
        conn.close()


def _run(tmp_path: Path, sql: str, *values: str) -> None:
    conn = open_database(tmp_path)
    try:
        conn.execute(sql, values)
        conn.commit()
    finally:
        conn.close()


def _rows(html: str) -> list[str]:
    return re.findall(r'<tr id="source-row-([^"]+)"', html)


def test_failed_then_frozen_sources_lead_the_enabled_ones(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("aa", "bb", "cc", "dd"))
    now = utcnow()
    _run(tmp_path, "UPDATE sources SET last_success_at = ?, last_changed_at = ?", ts(now), ts(now))
    old = ts(now - timedelta(days=400))
    _run(tmp_path, "UPDATE sources SET last_changed_at = ? WHERE id = 'cc'", old)
    _run(tmp_path, "UPDATE sources SET last_error = 'HTTP 404' WHERE id = 'dd'")
    assert _rows(client.get("/sources").text) == ["dd", "cc", "aa", "bb"]


def test_a_stale_source_is_marked_and_comes_before_the_frozen_ones(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("aa", "bb", "cc"))
    now, old = utcnow(), ts(utcnow() - timedelta(days=400))
    _run(tmp_path, "UPDATE sources SET last_success_at = ?, last_changed_at = ?", ts(now), ts(now))
    _run(tmp_path, "UPDATE sources SET last_changed_at = ? WHERE id = 'bb'", old)
    _run(tmp_path, "UPDATE sources SET last_success_at = ? WHERE id = 'cc'", old)
    page = client.get("/sources").text
    assert _rows(page) == ["cc", "bb", "aa"]
    assert '<span class="pill pill-warn">Stale</span>' in page
    assert 'data-state="enabled stale blocklist"' in page
    assert '<option value="stale">Stale</option>' in page


def test_disabled_sources_start_folded_under_their_count(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("on",), ("off-1", "off-2"))
    page = client.get("/sources").text
    above, fold = page.split('<details class="fold" id="disabled-sources">')
    assert _rows(above) == ["on"]
    assert _rows(fold) == ["off-1", "off-2"]
    assert "<span data-fold-count>2 disabled Sources</span></summary>" in fold
    assert "No Source is enabled" not in page


def test_the_fold_is_open_while_nothing_is_enabled(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, (), ("off",))
    page = client.get("/sources").text
    assert 'id="disabled-sources" open>' in page
    assert "No Source is enabled, so there is nothing to fetch." in page
    assert "1 disabled Source</span></summary>" in page


def test_a_key_error_on_a_disabled_source_opens_the_fold(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("on",))
    conn = open_database(tmp_path)
    try:
        create_custom_source(
            conn,
            source_id="custom-feed",
            name="Custom feed",
            url="https://feeds.example/list.txt",
            fmt="plain",
            kind="ip",
            category="malicious",
            enabled=False,
        )
        mark_needs_key(conn, "custom-feed", "header", "Auth-Key")
    finally:
        conn.close()
    assert 'id="disabled-sources" open>' not in client.get("/sources").text
    response = client.post(
        "/sources/custom-feed/key",
        data={"csrf": logged_in, "send_as": "header", "name": "bad name", "secret": "x"},
    )
    assert response.status_code == 400
    assert 'id="disabled-sources" open>' in response.text


def test_answered_pairs_sit_below_the_table_and_the_catalog_comes_last(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path, ("aa", "bb"))
    conn = open_database(tmp_path)
    try:
        answer_pair(conn, "aa", "bb", "separate")
    finally:
        conn.close()
    page = client.get("/sources").text
    order = [page.index(text) for text in ('id="sources-table"', 'id="list-pairs"', 'id="catalog"')]
    assert order == sorted(order)


def test_the_allowlist_opens_with_add_and_lists_every_entry(
    client: TestClient, logged_in: str
) -> None:
    for i in range(30):
        client.post("/allowlist", data={"csrf": logged_in, "value": f"host{i}.example.com"})
    page = client.get("/allowlist").text
    headings = re.findall(r"<h2>([^<]+)</h2>", page)
    assert headings == ["Add", "Your entries", "Find your own addresses", "Allowlist Sources"]
    assert page.count('aria-label="Remove host') == 30
    assert '<details class="fold">' in page  # Import from a file


def test_a_refused_import_leaves_the_import_form_open(client: TestClient, logged_in: str) -> None:
    response = client.post("/allowlist/import", data={"csrf": logged_in})
    assert response.status_code == 400
    assert '<details class="fold" open>' in response.text
