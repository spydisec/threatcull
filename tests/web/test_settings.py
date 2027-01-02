# SPDX-License-Identifier: AGPL-3.0-only
"""``GET /settings`` and ``POST /settings/pipeline``: the Pipeline settings form."""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.web.conftest import csrf_from
from threatcull.store.db import open_database
from threatcull.store.settings import INT_BOUNDS, Settings, load_settings, save_settings
from threatcull.web.routes.settings import (
    PIPELINE_LABELS,
    PIPELINE_PERCENTS,
    PIPELINE_UNITS,
    pipeline_form_values,
)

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


def _shown(values: dict[str, str]) -> dict[str, str]:
    """The hidden ``orig_`` fields of a page that showed ``values``."""
    return {f"orig_{name}": value for name, value in values.items()}


# What a page loaded with the default settings sends back as the values it showed.
_DEFAULT_SHOWN = _shown(pipeline_form_values(Settings()))


def _stored(tmp_path: Path) -> Settings:
    conn = open_database(tmp_path)
    try:
        return load_settings(conn)
    finally:
        conn.close()


def _store(tmp_path: Path, settings: Settings) -> None:
    conn = open_database(tmp_path)
    try:
        save_settings(conn, settings)
    finally:
        conn.close()


def _post(client: TestClient, csrf: str, **changes: str) -> httpx.Response:
    response: httpx.Response = client.post(
        "/settings/pipeline",
        data={**_DEFAULT_SHOWN, **_CHANGED, **changes, "csrf": csrf},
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
    # Each field carries the value the page showed.
    assert 'name="orig_tier_high" value="3"' in html
    assert 'name="orig_max_shrink" value="50"' in html
    assert "the next Compile uses the new values" in html


def test_every_field_has_a_label_and_a_unit() -> None:
    fields = {*INT_BOUNDS, *PIPELINE_PERCENTS}
    assert set(PIPELINE_LABELS) == fields
    assert set(PIPELINE_UNITS) == fields


@pytest.mark.parametrize(
    ("ratio", "shown"),
    [(0.125, "13"), (0.335, "34"), (0.5, "50"), (0.004, "1"), (0.999, "99")],
)
def test_a_ratio_shows_rounded_half_up_inside_the_range(ratio: float, shown: str) -> None:
    assert pipeline_form_values(Settings(max_shrink=ratio))["max_shrink"] == shown


# --- Saving ---------------------------------------------------------------------


def test_saving_stores_every_changed_value_and_redirects(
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


def test_saving_an_unchanged_form_changes_nothing(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    response = _post(client, logged_in, **pipeline_form_values(Settings()))

    assert response.status_code == 303
    assert _stored(tmp_path) == Settings()
    assert "Nothing to save: no Pipeline setting was changed." in client.get("/settings").text


def test_an_untouched_imported_ratio_survives_an_unrelated_save(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _store(tmp_path, Settings(max_shrink=0.333, max_stale_ratio=0.004))
    page = client.get("/settings").text
    assert 'name="max_shrink" value="33"' in page
    shown = pipeline_form_values(_stored(tmp_path))

    response = client.post(
        "/settings/pipeline",
        data={**_shown(shown), **shown, "tier_high": "4", "csrf": logged_in},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert _stored(tmp_path) == Settings(tier_high=4, max_shrink=0.333, max_stale_ratio=0.004)


def test_a_concurrent_change_to_another_field_survives(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    # User A loads the page; user B then saves a new high tier.
    shown = pipeline_form_values(_stored(tmp_path))
    _store(tmp_path, Settings(tier_high=5))

    # A, on the old page, changes only Stale after.
    response = client.post(
        "/settings/pipeline",
        data={**_shown(shown), **shown, "stale_after_hours": "48", "csrf": logged_in},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert _stored(tmp_path) == Settings(tier_high=5, stale_after_hours=48)


def test_a_change_is_checked_against_the_stored_values(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    # The page showed tiers 3 and 2, but someone has since saved 6 and 4.
    shown = pipeline_form_values(_stored(tmp_path))
    _store(tmp_path, Settings(tier_high=6, tier_medium=4))

    response = client.post(
        "/settings/pipeline",
        data={**_shown(shown), **shown, "tier_high": "4", "csrf": logged_in},
    )

    assert response.status_code == 400
    assert "The Medium tier must be lower than the High tier." in response.text
    assert _stored(tmp_path) == Settings(tier_high=6, tier_medium=4)


# --- Refused values -------------------------------------------------------------

_RATIO_MESSAGE = "The Shrink limit and the Stale limit must be 1 to 99 percent."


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
        ({"max_shrink": "0"}, _RATIO_MESSAGE),
        ({"max_stale_ratio": "100"}, _RATIO_MESSAGE),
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
    response = _post(client, logged_in, **changes)

    assert response.status_code == 400
    assert f'<p class="error" role="alert" id="pipeline-error">{message}</p>' in response.text
    # The form keeps what the user typed, the refused value included, and what the page
    # first showed, so a corrected save still compares against it.
    for name, value in {**_CHANGED, **changes}.items():
        assert f'name="{name}" value="{value}"' in response.text
    for name, value in _DEFAULT_SHOWN.items():
        assert f'name="{name}" value="{value}"' in response.text
    assert _stored(tmp_path) == Settings()


def test_a_missing_field_gets_a_message(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    data = {key: value for key, value in _CHANGED.items() if key != "tier_high"}
    response = client.post("/settings/pipeline", data={**_DEFAULT_SHOWN, **data, "csrf": logged_in})

    assert response.status_code == 400
    assert "High tier must be a whole number." in response.text
    assert _stored(tmp_path) == Settings()


# --- Who may save ----------------------------------------------------------------


def test_saving_needs_the_csrf_token(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    response = _post(client, "wrong")

    assert response.status_code == 403
    assert _stored(tmp_path) == Settings()


def test_saving_needs_a_login(client: TestClient, admin: str, tmp_path: Path) -> None:
    # A valid CSRF token for the anonymous session, so the login check is what refuses.
    csrf = csrf_from(client.get("/login").text)

    response = _post(client, csrf)

    assert response.status_code == 303
    assert response.headers["location"] == "/login"
    assert _stored(tmp_path) == Settings()


@pytest.mark.parametrize(
    ("changes", "marked"),
    [
        ({"tier_medium": "3", "tier_high": "3"}, ["tier_high", "tier_medium"]),
        (
            {"active_window_days": "30", "retention_days": "10"},
            ["active_window_days", "retention_days"],
        ),
        ({"max_shrink": "0"}, ["max_shrink", "max_stale_ratio"]),
        ({"tier_high": "101"}, ["tier_high"]),
    ],
)
def test_an_error_about_two_fields_marks_both(
    client: TestClient, logged_in: str, changes: dict[str, str], marked: list[str]
) -> None:
    response = _post(client, logged_in, **changes)
    fields = re.findall(r'<input type="number" name="(\w+)"([^>]*)>', response.text)
    assert sorted(name for name, rest in fields if 'aria-invalid="true"' in rest) == marked
    assert sum("autofocus" in rest for _, rest in fields) == 1
