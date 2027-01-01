# SPDX-License-Identifier: AGPL-3.0-only
"""The layout of Settings, Lookup, the login box and the message pages."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _positions(page: str, *marks: str) -> list[int]:
    return [page.index(mark) for mark in marks]


def test_settings_group_the_pipeline_and_put_storage_last(
    client: TestClient, logged_in: str
) -> None:
    page = client.get("/settings").text
    found = _positions(
        page,
        ">Scoring</h3>",
        'name="active_window_days"',
        'name="tier_medium"',
        ">Safety</h3>",
        'name="stale_after_hours"',
        'name="max_stale_ratio"',
        'id="api-tokens"',
        'id="configuration"',
        'id="storage"',
    )
    assert found == sorted(found)


def test_every_pipeline_field_still_carries_its_original_value(
    client: TestClient, logged_in: str
) -> None:
    page = client.get("/settings").text
    for name in (
        "active_window_days",
        "retention_days",
        "stale_after_hours",
        "frozen_after_days",
        "tier_high",
        "tier_medium",
        "max_shrink",
        "max_stale_ratio",
    ):
        assert page.count(f' name="{name}"') == 1
        assert page.count(f' name="orig_{name}"') == 1


def test_a_mistyped_lookup_marks_the_field_it_is_about(client: TestClient, logged_in: str) -> None:
    page = client.get("/lookup", params={"q": "not an address"}).text
    assert 'aria-invalid="true" aria-describedby="lookup-error"' in page
    assert 'role="alert" id="lookup-error"' in page
    assert "aria-invalid" not in client.get("/lookup").text


def test_logged_out_messages_use_the_login_box(client: TestClient) -> None:
    page = client.post("/runs/now", data={"csrf": "stale"}).text
    assert "Session expired" in page
    assert '<section class="card login">' in page
    assert 'class="login-brand"' in page


def test_logged_in_messages_keep_the_normal_page(client: TestClient, logged_in: str) -> None:
    page = client.get("/no-such-page").text
    assert '<section class="card">' in page
    assert 'class="login-brand"' not in page
