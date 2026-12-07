# SPDX-License-Identifier: AGPL-3.0-only
"""``GET /settings`` and ``POST /settings/pipeline``: the Pipeline settings form."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from threatcull.store.db import open_database
from threatcull.store.settings import Settings, load_settings

# A valid form that changes every value from its default.
_CHANGED = {
    "active_window_days": "14",
    "retention_days": "60",
    "stale_after_hours": "48",
    "tier_high": "4",
    "tier_medium": "2",
    "frozen_after_days": "45",
    "max_shrink": "40",
    "max_stale_ratio": "25",
}


def _stored(tmp_path: Path) -> Settings:
    conn = open_database(tmp_path)
    try:
        return load_settings(conn)
    finally:
        conn.close()


def _post(client: TestClient, csrf: str, **changes: str) -> httpx.Response:
    response: httpx.Response = client.post(
        "/settings/pipeline",
        data={**_CHANGED, **changes, "csrf": csrf},
        follow_redirects=False,
    )
    return response


def test_settings_page_requires_login(client: TestClient) -> None:
    response = client.get("/settings", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login"


def test_settings_page_shows_the_pipeline_settings(client: TestClient, logged_in: str) -> None:
    response = client.get("/settings")
    assert response.status_code == 200
    assert "<h2>Pipeline</h2>" in response.text
    assert "Stale after" in response.text
    assert "Business Mode" not in response.text


def test_the_business_mode_toggle_is_gone(client: TestClient, logged_in: str) -> None:
    response = client.post("/settings/business-mode", data={"csrf": logged_in, "on": "false"})
    assert response.status_code in {404, 405}


def test_settings_page_shows_frozen_after(client: TestClient, logged_in: str) -> None:
    html = client.get("/settings").text
    assert "Frozen after" in html
    assert 'name="frozen_after_days" value="30" min="1" max="3650"' in html


def test_the_form_shows_the_current_values_and_bounds(client: TestClient, logged_in: str) -> None:
    html = client.get("/settings").text
    assert 'action="/settings/pipeline"' in html
    assert 'name="active_window_days" value="7" min="1" max="365"' in html
    assert 'name="tier_high" value="3" min="1" max="100"' in html
    # The ratios show as whole percentages.
    assert 'name="max_shrink" value="50" min="1" max="99"' in html
    assert 'name="max_stale_ratio" value="30" min="1" max="99"' in html
    assert "the next Compile uses the new values" in html


# --- Saving ---------------------------------------------------------------------


def test_saving_stores_every_value_and_redirects(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    response = _post(client, logged_in)

    assert response.status_code == 303
    assert response.headers["location"] == "/settings"
    assert _stored(tmp_path) == Settings(
        active_window_days=14,
        retention_days=60,
        stale_after_hours=48,
        tier_high=4,
        tier_medium=2,
        frozen_after_days=45,
        max_shrink=0.4,
        max_stale_ratio=0.25,
    )
    page = client.get("/settings").text
    assert "Pipeline settings saved. The next Compile uses them." in page
    assert 'name="tier_high" value="4"' in page
    assert 'name="max_shrink" value="40"' in page


def test_saving_starts_no_compile(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    _post(client, logged_in)

    conn = open_database(tmp_path)
    try:
        runs = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
    finally:
        conn.close()
    assert runs == 0


# --- Refused values -------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"active_window_days": "0"}, "Active window must be 1 to 365 days."),
        ({"stale_after_hours": "9000"}, "Stale after must be 1 to 8760 hours."),
        ({"tier_high": "101"}, "High tier must be 1 to 100 Sources."),
        (
            {"tier_medium": "3", "tier_high": "3"},
            "The Medium tier must be lower than the High tier.",
        ),
        (
            {"active_window_days": "30", "retention_days": "10"},
            "Retention must be at least as long as the Active window.",
        ),
        ({"max_shrink": "0"}, "The Shrink limit and the Stale limit must be 1 to 99 percent."),
        (
            {"max_stale_ratio": "100"},
            "The Shrink limit and the Stale limit must be 1 to 99 percent.",
        ),
        ({"retention_days": "ten"}, "Retention must be a whole number."),
        ({"max_shrink": "12.5"}, "Shrink limit must be a whole number."),
        ({"tier_medium": ""}, "Medium tier must be a whole number."),
        ({"stale_after_hours": "1_0"}, "Stale after must be a whole number."),
    ],
)
def test_a_refused_value_changes_nothing_and_keeps_the_entry(
    client: TestClient,
    logged_in: str,
    tmp_path: Path,
    changes: dict[str, str],
    message: str,
) -> None:
    response = client.post("/settings/pipeline", data={**_CHANGED, **changes, "csrf": logged_in})

    assert response.status_code == 400
    assert f'<p class="error" role="alert">{message}</p>' in response.text
    # The form keeps what the user typed, the refused value included.
    for name, value in {**_CHANGED, **changes}.items():
        assert f'name="{name}" value="{value}"' in response.text
    assert _stored(tmp_path) == Settings()


def test_a_missing_field_gets_a_message(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    data = {key: value for key, value in _CHANGED.items() if key != "tier_high"}
    response = client.post("/settings/pipeline", data={**data, "csrf": logged_in})

    assert response.status_code == 400
    assert "High tier must be a whole number." in response.text
    assert _stored(tmp_path) == Settings()


# --- Who may save ----------------------------------------------------------------


def test_saving_needs_the_csrf_token(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    response = _post(client, "wrong")

    assert response.status_code == 403
    assert _stored(tmp_path) == Settings()


def test_saving_needs_a_login(client: TestClient, admin: str, tmp_path: Path) -> None:
    response = _post(client, "anything")

    assert response.status_code in {303, 403}
    assert _stored(tmp_path) == Settings()
