# SPDX-License-Identifier: AGPL-3.0-only
"""Streamed selection and rendering: write each Output from the ``scored`` table to a file."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO, cast
from urllib.parse import urlsplit, urlunsplit

from threatcull.indicators import IndicatorKind
from threatcull.outputs.files import output_path
from threatcull.outputs.render import (
    LINE_FORMATS,
    Attribution,
    RenderContext,
    entry,
    head,
    line,
    tail,
)
from threatcull.policy.allowlist import Allowlist
from threatcull.policy.scoring import (
    ALLOWLISTED,
    HOME_NETWORK,
    INDICATOR_COLUMNS,
    NOT_EXCLUDED,
    ScoredIndicator,
    min_score,
    to_scored,
)
from threatcull.store.outputs import OUTPUT_INDICATOR_KINDS, OutputSpec
from threatcull.store.settings import Settings
from threatcull.store.sources import Source

# Same order as ``select()``: strongest first, then most recently seen, then by value.
# ``:not_excluded`` binds NOT_EXCLUDED, so the Allowlist and own-network rows drop out.
_SELECT = """
    SELECT {columns} FROM scored
    WHERE allowlisted = :not_excluded AND score >= :min_score
        AND kind IN (SELECT value FROM json_each(:kinds))
        AND EXISTS (
            SELECT 1 FROM json_each(:categories) AS wanted
            WHERE instr(',' || scored.categories || ',', ',' || wanted.value || ',') > 0
        )
    ORDER BY score DESC, last_seen DESC, value ASC
    LIMIT :limit
"""


@dataclass(frozen=True, slots=True)
class StagedOutput:
    """An Output rendered to ``tmp``, waiting to replace ``path``."""

    name: str
    path: Path
    tmp: Path
    count: int


_BATCH = 10_000


def mark_allowlisted(
    conn: sqlite3.Connection, allowlist: Allowlist, home: Allowlist | None = None
) -> int:
    """Flag every ``scored`` row the Allowlist excludes; returns how many.

    Rows an own-network entry matches get ``allowlisted = HOME_NETWORK`` (even when
    the Allowlist matches them too), the rest ``ALLOWLISTED``, in one SQL pass.
    """

    def excluded(value: str, kind: str) -> int:
        indicator_kind = cast(IndicatorKind, kind)
        if home is not None and home.match(value, indicator_kind) is not None:
            return HOME_NETWORK
        return ALLOWLISTED if allowlist.match(value, indicator_kind) is not None else NOT_EXCLUDED

    conn.create_function("threatcull_allowlisted", 2, excluded, deterministic=True)
    try:
        return conn.execute(
            "UPDATE scored SET allowlisted = threatcull_allowlisted(value, kind) "
            "WHERE threatcull_allowlisted(value, kind) != ?",
            (NOT_EXCLUDED,),
        ).rowcount
    finally:
        conn.create_function("threatcull_allowlisted", 2, None)


def home_hits(conn: sqlite3.Connection, limit: int) -> tuple[int, tuple[tuple[str, str], ...]]:
    """How many ``scored`` rows own-network entries excluded, and the first ``limit`` of them.

    Each hit is ``(value, comma-joined sorted Source ids)``, ordered by value.
    """
    count: int = conn.execute(
        "SELECT COUNT(*) FROM scored WHERE allowlisted = ?", (HOME_NETWORK,)
    ).fetchone()[0]
    rows = conn.execute(
        "SELECT value, source_ids FROM scored WHERE allowlisted = ? ORDER BY value LIMIT ?",
        (HOME_NETWORK, limit),
    )
    hits = tuple(
        (row["value"], ",".join(sorted(set(row["source_ids"].split(","))))) for row in rows
    )
    return count, hits


def stage_output(
    conn: sqlite3.Connection,
    spec: OutputSpec,
    out_dir: Path,
    *,
    generated_at: str,
    sources: Mapping[str, Source],
    settings: Settings,
) -> StagedOutput:
    """Render ``spec`` to a temp file next to its final path, one Indicator at a time."""
    path = output_path(out_dir, spec)
    body = path.with_name(f".{path.name}.body.tmp")
    tmp = path.with_name(f".{path.name}.tmp")
    names = {source_id: source.name for source_id, source in sources.items()}
    ctx = RenderContext(spec.name, generated_at, (), names)
    contributing: set[str] = set()
    count = 0
    try:
        with body.open("w", encoding="utf-8") as out:
            if spec.format in LINE_FORMATS:
                count = _write_lines(conn, spec, settings, out, contributing)
            else:
                for item in _selected(conn, spec, settings):
                    out.write(entry(spec.format, item, ctx, count))
                    contributing.update(item.source_ids)
                    count += 1
        ctx = RenderContext(spec.name, generated_at, _attributions(contributing, sources), names)
        with tmp.open("wb") as out, body.open("rb") as rendered:
            out.write(head(spec.format, ctx, count).encode("utf-8"))
            shutil.copyfileobj(rendered, out)
            out.write(tail(spec.format, count).encode("utf-8"))
            # On disk before the publish renames it over the live file: after a power
            # cut the Output is either the previous one or this one, never empty.
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    finally:
        body.unlink(missing_ok=True)
    return StagedOutput(spec.name, path, tmp, count)


def _params(spec: OutputSpec, settings: Settings) -> dict[str, object]:
    return {
        "not_excluded": NOT_EXCLUDED,
        "min_score": min_score(spec.min_tier, settings),
        "kinds": json.dumps(OUTPUT_INDICATOR_KINDS[spec.kind]),
        "categories": json.dumps(sorted(spec.categories)),
        "limit": spec.max_entries or -1,
    }


def _selected(
    conn: sqlite3.Connection, spec: OutputSpec, settings: Settings
) -> Iterator[ScoredIndicator]:
    for row in conn.execute(_SELECT.format(columns=INDICATOR_COLUMNS), _params(spec, settings)):
        item = to_scored(row, settings)
        if item is not None:
            yield item


def _write_lines(
    conn: sqlite3.Connection,
    spec: OutputSpec,
    settings: Settings,
    out: TextIO,
    contributing: set[str],
) -> int:
    """Write a value-only format in batches; returns the number of entries.

    These formats need the value and nothing else, so this skips building a
    ScoredIndicator per row. Rows that share a set of Sources share a ``source_ids``
    string, so the contributing Sources come from the distinct strings.
    """
    count = 0
    combos: set[str] = set()
    cursor = conn.execute(_SELECT.format(columns="value, source_ids"), _params(spec, settings))
    while rows := cursor.fetchmany(_BATCH):
        out.write("".join([line(spec.format, value) for value, _ in rows]))
        combos.update([source_ids for _, source_ids in rows])
        count += len(rows)
    contributing.update(source_id for combo in combos for source_id in combo.split(","))
    return count


def _attributions(
    source_ids: Collection[str], sources: Mapping[str, Source]
) -> tuple[Attribution, ...]:
    ordered = sorted(source_ids, key=lambda source_id: sources[source_id].name)
    return tuple(Attribution(sources[sid].name, _public_url(sources[sid].url)) for sid in ordered)


def _public_url(url: str) -> str:
    """A feed URL safe to publish in an Output header: never a path on the ThreatCull
    host, and never credentials or query strings (they often carry API keys)."""
    if url.startswith("file://"):
        return "local file"
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "(feed URL hidden)"
    if not host:
        return "(feed URL hidden)"
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
