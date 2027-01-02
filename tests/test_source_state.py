# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from threatcull.clock import ts
from threatcull.health import fetch_state, source_state
from threatcull.store.settings import Settings
from threatcull.store.sources import Source

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
LONG_AGO = ts(NOW - timedelta(days=400))
RECENT = ts(NOW - timedelta(hours=1))


def _source(**overrides: Any) -> Source:
    base = Source(
        id="s",
        name="S",
        family="s",
        url="https://feeds.example/s.txt",
        format="plain",
        kind="ip",
        role="blocklist",
        category="malicious",
        refresh_minutes=60,
        csv_column=0,
        json_keys=(),
        custom=False,
        enabled=True,
        disabled_reason=None,
        etag=None,
        last_modified=None,
        last_success_at=None,
        last_attempt_at=None,
        last_error=None,
        last_changed_at=None,
    )
    return replace(base, **overrides)


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, "never fetched"),
        ({"last_success_at": RECENT}, "ok"),
        ({"last_error": "HTTP 500"}, "failed"),
        ({"last_success_at": RECENT, "last_error": "HTTP 500"}, "failed"),
        ({"enabled": False, "last_error": "HTTP 500"}, "failed"),
        ({"enabled": False, "last_success_at": RECENT}, "ok"),
    ],
)
def test_fetch_state_ignores_the_enabled_flag(overrides: dict[str, Any], expected: str) -> None:
    assert fetch_state(_source(**overrides)) == expected


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, "never fetched"),
        ({"last_success_at": RECENT, "last_changed_at": RECENT}, "ok"),
        ({"last_success_at": RECENT, "last_changed_at": LONG_AGO}, "frozen"),
        ({"last_error": "HTTP 500", "last_changed_at": LONG_AGO}, "failed"),
        ({"last_success_at": LONG_AGO}, "Stale"),
        # A Frozen Source's entries count; a Stale one's do not, so Stale comes first.
        ({"last_success_at": LONG_AGO, "last_changed_at": LONG_AGO}, "Stale"),
        ({"last_success_at": LONG_AGO, "last_error": "HTTP 500"}, "failed"),
        ({"role": "allowlist", "last_success_at": LONG_AGO}, "ok"),
        ({"enabled": False, "last_error": "HTTP 500"}, "disabled"),
        ({"enabled": False, "last_success_at": RECENT, "last_changed_at": LONG_AGO}, "disabled"),
        # Allowlists are never Frozen.
        ({"role": "allowlist", "last_success_at": RECENT, "last_changed_at": LONG_AGO}, "ok"),
        # Frozen needs a successful Fetch; without one the Source still waits.
        ({"last_changed_at": LONG_AGO}, "never fetched"),
    ],
)
def test_source_state_takes_the_first_matching_state(
    overrides: dict[str, Any], expected: str
) -> None:
    assert source_state(_source(**overrides), now=NOW, settings=Settings()) == expected
