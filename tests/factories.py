# SPDX-License-Identifier: AGPL-3.0-only
"""Builders for test data."""

import sqlite3
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any

import yaml

from threatcull.catalog import CatalogEntry
from threatcull.indicators import Indicator
from threatcull.outputs.formats import OutputFormat
from threatcull.outputs.render import RenderContext, entry, head, tail
from threatcull.policy.scoring import (
    ScoredIndicator,
    create_scored_table,
    drop_scored_table,
    to_scored,
)
from threatcull.store.settings import Settings
from threatcull.store.sightings import apply_fetched, stage_fetched
from threatcull.store.source_pairs import load_groups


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


def render(fmt: OutputFormat, items: Sequence[ScoredIndicator], ctx: RenderContext) -> str:
    """Render a whole Output in memory from the pieces the Compile streams to a file."""
    body = "".join(entry(fmt, item, ctx, index) for index, item in enumerate(items))
    return head(fmt, ctx, len(items)) + body + tail(fmt, len(items))


def all_scored(
    conn: sqlite3.Connection, *, now: datetime, settings: Settings
) -> list[ScoredIndicator]:
    """Every scored Indicator, read from the ``scored`` table the Compile builds."""
    create_scored_table(conn, now=now, settings=settings, groups=load_groups(conn))
    try:
        rows = conn.execute("SELECT * FROM scored ORDER BY rowid").fetchall()
    finally:
        drop_scored_table(conn)
    return [item for item in (to_scored(row, settings) for row in rows) if item is not None]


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
