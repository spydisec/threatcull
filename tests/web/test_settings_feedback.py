# SPDX-License-Identifier: AGPL-3.0-only
"""Settings page feedback: where results show, what they say, and what a refresh does."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from threatcull.clock import utcnow
from threatcull.store.api_tokens import create_api_token
from threatcull.store.db import open_database
from threatcull.store.settings import load_settings

_NEW_OUTPUT = (
    b"threatcull_config: 1\n"
    b"outputs:\n"
    b"  - {name: partner-ips, kind: ip, categories: [malicious], min_tier: high,\n"
    b"     max_entries: null, format: plain}\n"
)


def _import(client: TestClient, csrf: str, body: bytes) -> str:
    response = client.post(
        "/settings/import",
        data={"csrf": csrf},
        files={"file": ("config.yaml", body, "application/yaml")},
    )
    assert response.status_code in (200, 400), response.text
    return str(response.text)


@pytest.mark.parametrize(
    "path",
    [
        "/settings/api-tokens",
        "/settings/api-tokens/revoke",
        "/settings/pipeline",
        "/settings/import",
    ],
)
def test_get_on_a_settings_form_address_goes_back_to_settings(
    client: TestClient, logged_in: str, path: str
) -> None:
    response = client.get(path, follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/settings"


def test_import_that_mints_feed_tokens_is_not_cached(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/settings/import",
        data={"csrf": logged_in},
        files={"file": ("config.yaml", _NEW_OUTPUT, "application/yaml")},
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    # The token sits in a copy field, as the API token reveal does.
    assert 'data-copy="new-feed-token-1"' in response.text
    assert "refreshing this page won't show them again" in response.text


def test_import_result_and_error_show_at_the_import_heading(
    client: TestClient, logged_in: str
) -> None:
    page = client.get("/settings").text
    assert 'action="/settings/import#import"' in page
    assert 'id="import"' in page
    result = _import(client, logged_in, _NEW_OUTPUT)
    # The result comes before the form, right under the heading the form scrolls to.
    assert result.index('class="import-result"') < result.index('action="/settings/import')


def test_reimporting_an_export_reports_nothing_to_change(
    client: TestClient, logged_in: str
) -> None:
    exported = client.get("/settings/export").content
    page = _import(client, logged_in, exported)
    assert "updated settings" not in page.lower()
    assert "Nothing to change: this install already matches the file." in page


def test_import_names_only_the_settings_that_changed(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    page = _import(client, logged_in, b"threatcull_config: 1\nsettings:\n  retention_days: 60\n")
    result = page.split('class="import-result"', 1)[1].split("</div>", 1)[0]
    assert "Updated settings: retention_days</li>" in result
    conn = open_database(tmp_path)
    try:
        assert load_settings(conn).retention_days == 60
    finally:
        conn.close()


def test_import_of_a_file_without_the_version_line_says_what_it_is(
    client: TestClient, logged_in: str
) -> None:
    page = _import(client, logged_in, b"hello: world\n")
    assert "Field required" not in page
    assert "not a ThreatCull configuration file" in page


def test_import_skip_line_names_an_allowlist_value_once(client: TestClient, logged_in: str) -> None:
    page = _import(
        client, logged_in, b"threatcull_config: 1\nallowlist:\n  - {value: 192.0.2.10, note: x}\n"
    )
    assert page.count("192.0.2.10") == 1, page


def test_import_lines_start_with_a_capital(client: TestClient, logged_in: str) -> None:
    page = _import(client, logged_in, _NEW_OUTPUT)
    assert "<li>Created Output partner-ips" in page


def test_creating_a_token_name_again_explains_the_first_one_exists(
    client: TestClient, logged_in: str
) -> None:
    first = client.post("/settings/api-tokens", data={"csrf": logged_in, "name": "monitoring"})
    assert first.status_code == 200
    again = client.post("/settings/api-tokens", data={"csrf": logged_in, "name": "monitoring"})
    assert again.status_code == 400
    assert "already exists" in again.text
    assert "shown once" in again.text.split("already exists", 1)[1].split("</p>", 1)[0]


def test_revoking_a_token_that_is_gone_redirects_with_a_plain_message(
    client: TestClient, logged_in: str
) -> None:
    response = client.post(
        "/settings/api-tokens/revoke",
        data={"name": "gone", "csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/settings"
    page = client.get("/settings").text
    assert "no API token" not in page
    assert "API token gone does not exist. It may have been revoked already." in page


def test_revoke_confirm_box_and_flash_name_the_token(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        create_api_token(conn, "script", "admin", now=utcnow())
    finally:
        conn.close()
    page = client.get("/settings").text
    assert 'aria-label="Confirm revoking API token script"' in page
    client.post(
        "/settings/api-tokens/revoke",
        data={"name": "script", "csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert "API token script revoked." in client.get("/settings").text


def _pipeline_form(page_values: dict[str, str], **changes: str) -> dict[str, str]:
    data = dict(page_values)
    data.update({f"orig_{name}": value for name, value in page_values.items()})
    data.update(changes)
    return data


_DEFAULT_FORM = {
    "active_window_days": "7",
    "retention_days": "30",
    "stale_after_hours": "72",
    "frozen_after_days": "30",
    "tier_high": "3",
    "tier_medium": "2",
    "max_shrink": "50",
    "max_stale_ratio": "50",
}


@pytest.mark.parametrize("value", ["31.0", "31.", "3.1e1", "3.10E+1"])
def test_pipeline_accepts_a_whole_number_the_browser_allows(
    client: TestClient, logged_in: str, tmp_path: Path, value: str
) -> None:
    data = _pipeline_form(_DEFAULT_FORM, retention_days=value)
    response = client.post(
        "/settings/pipeline", data={"csrf": logged_in, **data}, follow_redirects=False
    )
    assert response.status_code == 303, response.text
    conn = open_database(tmp_path)
    try:
        assert load_settings(conn).retention_days == 31
    finally:
        conn.close()


@pytest.mark.parametrize("value", ["31.5", "1e99", "-3", "abc"])
def test_pipeline_error_marks_the_field(client: TestClient, logged_in: str, value: str) -> None:
    data = _pipeline_form(_DEFAULT_FORM, retention_days=value)
    response = client.post("/settings/pipeline", data={"csrf": logged_in, **data})
    assert response.status_code == 400
    html = response.text
    field = html.split('name="retention_days"', 1)[1].split(">", 1)[0]
    assert 'aria-invalid="true"' in field
    assert 'aria-describedby="pipeline-error"' in field
    assert "autofocus" in field
    assert 'id="pipeline-error"' in html
    other = html.split('name="tier_high"', 1)[1].split(">", 1)[0]
    assert "aria-invalid" not in other
