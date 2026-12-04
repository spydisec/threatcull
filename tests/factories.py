# SPDX-License-Identifier: AGPL-3.0-only
"""Builders for test data."""

import sqlite3
from collections.abc import Iterable
from datetime import datetime
from typing import Any

import yaml

from threatcull.catalog import CatalogEntry
from threatcull.indicators import Indicator
from threatcull.store.sightings import apply_fetched, stage_fetched


def apply_listing(
    conn: sqlite3.Connection,
    source_id: str,
    indicators: Iterable[Indicator],
    *,
    now: datetime,
    etag: str | None = None,
    last_modified: str | None = None,
) -> tuple[int, int]:
    """Make ``indicators`` the Source's current Sightings, as a successful Fetch does.

    Stages them and applies them with the same two calls ``fetching.fetch_source``
    makes, without a download. Returns (added, removed).
    """
    stage_fetched(conn, indicators)
    return apply_fetched(conn, source_id, now=now, etag=etag, last_modified=last_modified)


def make_entry(**overrides: Any) -> CatalogEntry:
    base: dict[str, Any] = {
        "id": "test-source",
        "name": "Test Source",
        "url": "https://example.com/list.txt",
        "format": "plain",
        "kind": "ip",
        "category": "malicious",
        "refresh_minutes": 60,
    }
    base.update(overrides)
    return CatalogEntry.model_validate(base)


class _NoAliasDumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def dump_yaml(data: Any) -> str:
    """YAML without anchors or aliases (a Catalog update refuses them)."""
    return yaml.dump(data, Dumper=_NoAliasDumper, sort_keys=False)
