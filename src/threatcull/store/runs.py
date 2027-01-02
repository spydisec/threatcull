# SPDX-License-Identifier: AGPL-3.0-only
"""Runs: the recorded history of every Fetch and Compile."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal

from threatcull.clock import ts
from threatcull.timing import StageTimer

RunType = Literal["fetch", "compile"]
RunStatus = Literal["running", "ok", "not_modified", "failed", "blocked"]

# The ``counts`` column holds one JSON object of integers per Run. This module owns its
# keys: writers build it with FetchCounts or CompileCounts, and readers go through
# Run.fetch_counts, Run.compile_counts and Run.counts_json(). A Run that counted
# nothing (``not_modified``, ``failed``, or one still ``running``) stores ``{}``.
#
# fetch:    parsed, valid, invalid (lines in the downloaded file) and added, removed
#           (Sightings). Only an ``ok`` Fetch writes them.
# compile:  one key per Output name with the Indicators it holds, plus ``home_hits``
#           when the Compile found entries on the operator's own network. Output names
#           never contain ``_`` (store.outputs.NAME_PATTERN), so ``home_hits`` cannot
#           clash with one. ``ok`` and ``blocked`` Compiles write them.
_HOME_HITS = "home_hits"

# The ``stats`` column holds one JSON object per Run. An ok or blocked Compile stores
# CompileStats.to_json() there; every Run since 2.4 adds ``timings``, seconds per stage.
# A Run that recorded neither stores ``{}``. Only this module reads or writes the column.
_TIMINGS = "timings"


@dataclass(frozen=True, slots=True)
class FetchCounts:
    """What an ``ok`` Fetch counted. A field reads 0 when the Run recorded none."""

    parsed: int = 0
    valid: int = 0
    invalid: int = 0
    added: int = 0
    removed: int = 0

    def to_json(self) -> dict[str, int]:
        return {
            "parsed": self.parsed,
            "valid": self.valid,
            "invalid": self.invalid,
            "added": self.added,
            "removed": self.removed,
        }

    @classmethod
    def from_json(cls, raw: Mapping[str, int]) -> FetchCounts:
        return cls(
            parsed=raw.get("parsed", 0),
            valid=raw.get("valid", 0),
            invalid=raw.get("invalid", 0),
            added=raw.get("added", 0),
            removed=raw.get("removed", 0),
        )


@dataclass(frozen=True, slots=True)
class CompileCounts:
    """What a Compile counted: Indicators per Output name, and own-network hits."""

    outputs: Mapping[str, int] = field(default_factory=dict)
    home_hits: int = 0

    def to_json(self) -> dict[str, int]:
        counts = dict(self.outputs)
        if self.home_hits:
            counts[_HOME_HITS] = self.home_hits
        return counts

    @classmethod
    def from_json(cls, raw: Mapping[str, int]) -> CompileCounts:
        outputs = {name: count for name, count in raw.items() if name != _HOME_HITS}
        return cls(outputs=outputs, home_hits=raw.get(_HOME_HITS, 0))


@dataclass(frozen=True, slots=True)
class SourceShare:
    entries: int  # Indicators this Source lists in this Compile
    unique: int  # of those, how many no other Source lists
    # The Source that shares the most of these entries, and how many. None when no other
    # Source lists any of them, and for Runs recorded before this was counted.
    closest: str | None = None
    closest_shared: int = 0


@dataclass(frozen=True, slots=True)
class SourcePair:
    """Two Sources that list some of the same Indicators; ``a`` is the smaller id."""

    a: str
    b: str
    shared: int
    overlap: float  # ``shared`` divided by the entries of the smaller list, 0..1


@dataclass(frozen=True, slots=True)
class CompileStats:
    """How much a Compile cleaned up; ``policy.stats.compile_stats`` counts it."""

    listed: int  # entries across all fresh, enabled blocklist Sources
    unique: int  # distinct Indicators among them
    rejected: int  # lines the newest Fetch of each Source refused as invalid
    allowlisted: int
    home: int
    ranges: int = 0  # CIDR ranges left out of every Output
    tiers: dict[str, int] = field(default_factory=dict)
    sources: dict[str, SourceShare] = field(default_factory=dict)
    # Kept Indicators per kind and Tier, and per kind and category
    # (an Indicator in two categories counts in both). Empty for older Runs.
    kinds: dict[str, dict[str, int]] = field(default_factory=dict)
    categories: dict[str, dict[str, int]] = field(default_factory=dict)
    # Rows in the sightings table, disabled and Stale Sources included. Counted here, once
    # per Compile, so the Settings page never scans the table. None for older Runs.
    sightings: int | None = None
    # Each Source's kind at this Compile; a Source can change its kind later. Empty for
    # older Runs.
    source_kinds: dict[str, str] = field(default_factory=dict)
    # Every pair of Sources sharing an entry. Kept in memory for this Compile's questions
    # (``store.source_pairs``) and never stored, so a Run read back has none.
    pairs: tuple[SourcePair, ...] = field(default=(), compare=False)

    @property
    def duplicates(self) -> int:
        return self.listed - self.unique

    @property
    def published(self) -> int:
        """Distinct Indicators left with a Tier after the Allowlist (own network included)."""
        return sum(self.tiers.values())

    def kept(self, kind: str) -> int:
        return sum(self.kinds.get(kind, {}).values())

    def to_json(self) -> dict[str, Any]:
        return {
            "listed": self.listed,
            "unique": self.unique,
            "rejected": self.rejected,
            "allowlisted": self.allowlisted,
            "home": self.home,
            "ranges": self.ranges,
            "tiers": dict(self.tiers),
            "sources": {
                sid: [s.entries, s.unique, s.closest, s.closest_shared]
                for sid, s in self.sources.items()
            },
            "kinds": self.kinds,
            "categories": self.categories,
            "sightings": self.sightings,
            "source_kinds": self.source_kinds,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> CompileStats:
        return cls(
            listed=data["listed"],
            unique=data["unique"],
            rejected=data["rejected"],
            allowlisted=data["allowlisted"],
            home=data["home"],
            ranges=data.get("ranges", 0),
            tiers=dict(data["tiers"]),
            # Older Runs stored only the first two numbers.
            sources={sid: SourceShare(*share) for sid, share in data["sources"].items()},
            kinds={kind: dict(tiers) for kind, tiers in data.get("kinds", {}).items()},
            categories={kind: dict(c) for kind, c in data.get("categories", {}).items()},
            sightings=data.get("sightings"),
            source_kinds=dict(data.get("source_kinds", {})),
        )


# The ``home_hits`` column holds a JSON list of [value, Source ids] pairs, the ids
# joined with this separator.
_SOURCE_ID_SEPARATOR = ","


@dataclass(frozen=True, slots=True)
class HomeHit:
    """An entry on the operator's own network that a Compile found in its Sources."""

    value: str
    source_ids: tuple[str, ...]  # the Sources that list it


def _encode_home_hit(hit: HomeHit) -> list[str]:
    return [hit.value, _SOURCE_ID_SEPARATOR.join(hit.source_ids)]


def _decode_home_hit(pair: Sequence[str]) -> HomeHit:
    value, sources = pair
    return HomeHit(value, tuple(sources.split(_SOURCE_ID_SEPARATOR)))


@dataclass(frozen=True, slots=True)
class Run:
    id: int
    type: RunType
    source_id: str | None
    started_at: str
    finished_at: str | None
    status: RunStatus
    # The stored ``counts`` JSON. Read it through fetch_counts, compile_counts or
    # counts_json(); only this module looks at the raw keys.
    _counts: dict[str, int]
    error: str | None
    # A Compile's hits on the operator's own network, capped (compiling.HOME_HITS_CAP).
    home_hits: tuple[HomeHit, ...] = ()
    # What an ok or blocked Compile cleaned up; None for every other Run and for
    # Compiles recorded before Compile Stats existed.
    compile_stats: CompileStats | None = None
    # Seconds per stage, in the order the stages ran (``timing.StageTimer``); {} for
    # Runs recorded before 2.4.
    timings: dict[str, float] = field(default_factory=dict)

    @property
    def duration_seconds(self) -> int | None:
        """How long the Run took; ``None`` while it runs."""
        if self.finished_at is None:
            return None
        took = datetime.fromisoformat(self.finished_at) - datetime.fromisoformat(self.started_at)
        return max(0, int(took.total_seconds()))

    @property
    def fetch_counts(self) -> FetchCounts:
        """The counts of a Fetch Run; all zero for a Run that recorded none."""
        return FetchCounts.from_json(self._counts)

    @property
    def compile_counts(self) -> CompileCounts:
        """The counts of a Compile Run; empty for a Run that recorded none."""
        return CompileCounts.from_json(self._counts)

    def counts_json(self) -> dict[str, int]:
        """The counts as the API and the runs page show them; {} for a Run that counted
        nothing. The keys are those FetchCounts or CompileCounts write, by Run type."""
        if not self._counts:
            return {}
        counts = self.fetch_counts if self.type == "fetch" else self.compile_counts
        return counts.to_json()


# Fetch and Compile pass one logical ``now`` to both start_run and finish_run, so
# the Sightings and Outputs of a run share a timestamp. The real elapsed time is
# measured here with a monotonic clock and added at finish_run, so a run's
# finished_at shows how long it actually took. Keyed by connection and run id;
# a run is always started and finished on the same connection.
_started: dict[tuple[int, int], tuple[datetime, float]] = {}
_started_lock = threading.Lock()
_MAX_TRACKED = 1000  # runs that never finish (a crash mid-run) must not pile up
_monotonic = time.monotonic  # replaced in tests


def start_run(
    conn: sqlite3.Connection, run_type: RunType, *, now: datetime, source_id: str | None = None
) -> int:
    cursor = conn.execute(
        "INSERT INTO runs (type, source_id, started_at, status) VALUES (?, ?, ?, 'running')",
        (run_type, source_id, ts(now)),
    )
    run_id = int(cursor.lastrowid or 0)
    with _started_lock:
        if len(_started) >= _MAX_TRACKED:
            _started.clear()
        _started[(id(conn), run_id)] = (now, _monotonic())
    return run_id


def _finished_at(conn: sqlite3.Connection, run_id: int, now: datetime) -> datetime:
    """``now``, or the start plus the real elapsed time when that is later."""
    with _started_lock:
        started = _started.pop((id(conn), run_id), None)
    if started is None:
        return now
    logical_start, mark = started
    return max(now, logical_start + timedelta(seconds=_monotonic() - mark))


def finish_run(
    conn: sqlite3.Connection,
    run_id: int,
    status: RunStatus,
    *,
    now: datetime,
    counts: FetchCounts | CompileCounts | None = None,
    error: str | None = None,
    home_hits: Sequence[HomeHit] = (),
    compile_stats: CompileStats | None = None,
    timings: Mapping[str, float] | None = None,
) -> None:
    """Record how Run ``run_id`` ended.

    ``home_hits`` are the own-network values the Compile found in its Sources;
    Run.home_hits reads them back. ``timings`` holds seconds per stage; a Run that timed nothing
    passes ``None``.
    """
    conn.execute(
        "UPDATE runs SET finished_at = ?, status = ?, counts = ?, error = ?, home_hits = ?, "
        "stats = ? WHERE id = ?",
        (
            ts(_finished_at(conn, run_id, now)),
            status,
            json.dumps(counts.to_json() if counts is not None else {}),
            error,
            json.dumps([_encode_home_hit(hit) for hit in home_hits]),
            json.dumps(_stats_json(compile_stats, timings)),
            run_id,
        ),
    )


# The error of a Run whose recorded_run block ended without finishing it.
_UNFINISHED_ERROR = "ended without an outcome"


class RecordedRun:
    """A Run that :func:`recorded_run` started; the caller records its outcome with finish."""

    def __init__(self, conn: sqlite3.Connection, run_id: int, now: datetime) -> None:
        self.id = run_id
        # Stage timings for the Run's stats: every finished Run stores them.
        self.timer = StageTimer()
        self.finished = False
        self._conn = conn
        self._now = now

    def finish(
        self,
        status: RunStatus,
        *,
        counts: FetchCounts | CompileCounts | None = None,
        error: str | None = None,
        home_hits: Sequence[HomeHit] = (),
        compile_stats: CompileStats | None = None,
    ) -> None:
        """Record the Run's outcome, with the stage timings of :attr:`timer`."""
        finish_run(
            self._conn,
            self.id,
            status,
            now=self._now,
            counts=counts,
            error=error,
            home_hits=home_hits,
            compile_stats=compile_stats,
            timings=self.timer.to_json(),
        )
        self.finished = True


@contextmanager
def recorded_run(
    conn: sqlite3.Connection, run_type: RunType, *, now: datetime, source_id: str | None = None
) -> Iterator[RecordedRun]:
    """Start a Run for the block and make sure it leaves the block finished.

    The block records the outcome with ``run.finish``. When the block raises an
    Exception before that, the Run is finished ``failed`` with the error
    ``"<ExceptionType>: <message>"`` and the exception propagates. A block that
    ends without finishing its Run is a bug: the Run is finished ``failed`` and
    RuntimeError is raised.
    """
    run = RecordedRun(conn, start_run(conn, run_type, now=now, source_id=source_id), now)
    try:
        yield run
    except Exception as exc:
        if not run.finished:
            run.finish("failed", error=f"{type(exc).__name__}: {exc}")
        raise
    if not run.finished:
        run.finish("failed", error=_UNFINISHED_ERROR)
        raise RuntimeError(f"{run_type} Run {run.id} ended without an outcome")


def _to_run(row: sqlite3.Row) -> Run:
    stats = json.loads(row["stats"])
    return Run(
        id=row["id"],
        type=row["type"],
        source_id=row["source_id"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        status=row["status"],
        _counts=json.loads(row["counts"]),
        error=row["error"],
        home_hits=tuple(_decode_home_hit(pair) for pair in json.loads(row["home_hits"])),
        # A Compile recorded before Compile Stats existed has no "listed" key.
        compile_stats=CompileStats.from_json(stats) if "listed" in stats else None,
        timings=stats.get(_TIMINGS, {}),
    )


def _stats_json(
    compile_stats: CompileStats | None, timings: Mapping[str, float] | None
) -> dict[str, Any]:
    stats = compile_stats.to_json() if compile_stats is not None else {}
    if timings is not None:
        stats[_TIMINGS] = dict(timings)
    return stats


def recent_runs(conn: sqlite3.Connection, limit: int = 20) -> list[Run]:
    rows = conn.execute("SELECT * FROM runs ORDER BY started_at DESC, id DESC LIMIT ?", (limit,))
    return [_to_run(row) for row in rows]


def last_run(
    conn: sqlite3.Connection, run_type: RunType, *, statuses: Sequence[RunStatus] | None = None
) -> Run | None:
    """The most recent Run of ``run_type``, however many other-typed Runs came after it.

    Unlike filtering :func:`recent_runs` in Python, this never misses an old
    Compile behind a long run of Fetches (e.g. the scheduler's own Fetch
    cadence): the ``WHERE type = ?`` runs in SQL, not over a capped window.

    ``statuses``, when given, restricts the match to Runs that finished with one of
    those statuses (e.g. the dashboard's own-network alert must skip a failed
    Compile and fall back to the last one that actually finished).
    """
    if statuses is None:
        row = conn.execute(
            "SELECT * FROM runs WHERE type = ? ORDER BY started_at DESC, id DESC LIMIT 1",
            (run_type,),
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM runs WHERE type = :type "
            "AND status IN (SELECT value FROM json_each(:statuses)) "
            "ORDER BY started_at DESC, id DESC LIMIT 1",
            {"type": run_type, "statuses": json.dumps(list(statuses))},
        ).fetchone()
    return _to_run(row) if row is not None else None


INTERRUPTED_ERROR = "interrupted by restart"


def latest_run_id(conn: sqlite3.Connection) -> int:
    """The highest Run id so far (``0`` if none): a mark for :func:`fail_unfinished_runs`."""
    row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM runs").fetchone()
    return int(row[0])


def fail_unfinished_runs(
    conn: sqlite3.Connection,
    run_type: RunType,
    *,
    source_id: str | None,
    started_after: int,
    now: datetime,
    error: str,
) -> int:
    """Mark ``running`` Runs of this type (and Source) with id > ``started_after`` failed.

    For a crash after ``start_run`` but before ``finish_run``: the caller takes
    a mark with :func:`latest_run_id` first, so only the Run its own call
    started is closed, never an older row some other process left behind
    (those are :func:`fail_interrupted_runs`'s job). Returns how many.
    """
    return conn.execute(
        "UPDATE runs SET finished_at = ?, status = 'failed', error = ? "
        "WHERE type = ? AND source_id IS ? AND status = 'running' AND id > ?",
        (ts(now), error, run_type, source_id, started_after),
    ).rowcount


def fail_interrupted_runs(conn: sqlite3.Connection, *, now: datetime) -> int:
    """At start-up: every Run still ``running`` was cut short by a restart; mark it failed."""
    return conn.execute(
        "UPDATE runs SET finished_at = ?, status = 'failed', error = ? WHERE status = 'running'",
        (ts(now), INTERRUPTED_ERROR),
    ).rowcount


def compile_history(
    conn: sqlite3.Connection, *, since: str | None = None, limit: int = 2000
) -> list[Run]:
    """Finished Compiles that recorded Compile Stats or timings, oldest first: the newest
    ``limit``, or only those started at or after ``since``.

    A Compile recorded before Compile Stats existed has ``compile_stats`` None.
    """
    rows = conn.execute(
        "SELECT * FROM runs WHERE type = 'compile' AND status IN ('ok', 'blocked') "
        "AND stats != '{}' AND started_at >= ? ORDER BY started_at DESC, id DESC LIMIT ?",
        (since or "", limit),
    )
    return [_to_run(row) for row in rows][::-1]


def recent_fetches(conn: sqlite3.Connection, limit: int = 500) -> list[Run]:
    """The newest ``limit`` Fetch Runs, newest first."""
    rows = conn.execute(
        "SELECT * FROM runs WHERE type = 'fetch' ORDER BY started_at DESC, id DESC LIMIT ?",
        (limit,),
    )
    return [_to_run(row) for row in rows]


# The newest ok Fetch of each Source whose counts carry an ``invalid`` key.
# json_type is NULL only when the key is missing, so a Fetch recorded before
# ThreatCull counted invalid lines drops out and an older one takes its place.
_NEWEST_INVALID_COUNTS = """
    SELECT source_id, invalid FROM (
        SELECT source_id, started_at, id,
            json_extract(counts, '$.invalid') AS invalid,
            ROW_NUMBER() OVER (
                PARTITION BY source_id ORDER BY started_at DESC, id DESC
            ) AS newest
        FROM runs
        WHERE type = 'fetch' AND status = 'ok' AND source_id IS NOT NULL
            AND json_type(counts, '$.invalid') IS NOT NULL
    )
    WHERE newest = 1
    ORDER BY started_at DESC, id DESC
"""


def newest_invalid_counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Invalid lines per Source in its newest ``ok`` Fetch that counted them.

    Fetches recorded before ThreatCull counted invalid lines have no ``invalid``
    key; the lookup skips them and falls back to an older Fetch of that Source.
    """
    return {row["source_id"]: row["invalid"] for row in conn.execute(_NEWEST_INVALID_COUNTS)}


def running_run(conn: sqlite3.Connection, *, after_id: int = 0) -> Run | None:
    """The newest Run still marked ``running`` with an id above ``after_id``, if any."""
    row = conn.execute(
        "SELECT * FROM runs WHERE status = 'running' AND id > ? ORDER BY id DESC LIMIT 1",
        (after_id,),
    ).fetchone()
    return _to_run(row) if row is not None else None


def previous_duration(
    conn: sqlite3.Connection, run_type: RunType, *, source_id: str | None, before_id: int
) -> int | None:
    """Seconds the last finished Run of the same kind took, or ``None`` if unknown.

    Runs recorded before finish times were real (finished_at == started_at)
    don't count: their 0 s would be a wrong guide.
    """
    row = conn.execute(
        "SELECT started_at, finished_at FROM runs "
        "WHERE type = ? AND source_id IS ? AND id < ? AND status != 'running' "
        "AND finished_at IS NOT NULL AND finished_at > started_at "
        "ORDER BY id DESC LIMIT 1",
        (run_type, source_id, before_id),
    ).fetchone()
    if row is None:
        return None
    took = datetime.fromisoformat(row["finished_at"]) - datetime.fromisoformat(row["started_at"])
    return int(took.total_seconds())


def runs_after(conn: sqlite3.Connection, run_type: RunType, after_id: int) -> int:
    """How many Runs of ``run_type`` have an id above ``after_id``."""
    count: int = conn.execute(
        "SELECT COUNT(*) FROM runs WHERE type = ? AND id > ?", (run_type, after_id)
    ).fetchone()[0]
    return count
