# SPDX-License-Identifier: AGPL-3.0-only
"""Compile: Sightings → score → Allowlist → Tier → select → render → publish.

This module runs the steps in order and records the Run. Scoring happens in a SQLite
TEMP table and every Output is streamed to a temp file, so memory stays bounded however
many Indicators the Sources list. The Shrink Guard (``shrink_guard``) decides whether
the staged Outputs may replace the published ones.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from threatcull.clock import ts
from threatcull.health import stale_source_ids
from threatcull.outputs.files import missing_directories, sync_directory
from threatcull.outputs.stream import StagedOutput, home_hits, mark_allowlisted, stage_output
from threatcull.policy.allowlist import Allowlist
from threatcull.policy.scoring import create_scored_table, drop_scored_table
from threatcull.policy.stats import compile_stats
from threatcull.shrink_guard import (
    feeding_sources,
    rebaselined_outputs,
    scoring_groups,
    shrink_reasons,
)
from threatcull.store.allowlist import builtin_entries, mine_entries, operator_entries
from threatcull.store.db import transaction
from threatcull.store.maintenance import optimize_database, trim_write_ahead_log
from threatcull.store.outputs import list_outputs, record_published
from threatcull.store.runs import CompileCounts, CompileStats, HomeHit, recorded_run
from threatcull.store.settings import load_settings
from threatcull.store.sightings import prune
from threatcull.store.source_pairs import load_groups, refresh_questions
from threatcull.store.sources import list_sources
from threatcull.timing import StageTimer

_log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CompileReport:
    status: Literal["ok", "blocked"]
    counts: dict[str, int]
    reasons: tuple[str, ...] = ()
    allowlisted: int = 0
    stale_sources: tuple[str, ...] = ()
    # Scored Indicators an own-network entry excluded: a Source lists the operator's network.
    home_hit_count: int = 0
    home_hits: tuple[HomeHit, ...] = ()  # the first HOME_HITS_CAP
    stats: CompileStats | None = None
    # Outputs whose shrink check was skipped: a Source was disabled, or lists now count as
    # one, or the minimum changed, or this is the first Compile that records groups.
    rebaselined: tuple[str, ...] = ()


HOME_HITS_CAP = 100


def compile_outputs(
    conn: sqlite3.Connection, out_dir: Path, *, now: datetime, force: bool = False
) -> CompileReport:
    """Compile every Output into ``out_dir`` and record the Run.

    A Compile the Shrink Guard blocks keeps the previous Outputs and returns status
    ``blocked``; ``force`` publishes anyway. An exception records a failed Run and
    propagates. After an ok or blocked Compile it updates the questions about
    near-identical Sources (``store.source_pairs``), refreshes the planner statistics
    and empties the write-ahead log (``store.maintenance``).
    """
    with recorded_run(conn, "compile", now=now) as run:
        report = _compile(conn, out_dir, now=now, force=force, timer=run.timer)
        run.finish(
            report.status,
            counts=CompileCounts(outputs=report.counts, home_hits=report.home_hit_count),
            error="; ".join(report.reasons) or None,
            home_hits=report.home_hits,
            compile_stats=report.stats,
        )
    if report.stats is not None:
        try:
            refresh_questions(conn, report.stats)
        except sqlite3.Error:
            # The Run is recorded and the Outputs are published; the next Compile asks again.
            _log.exception("could not save the questions about near-identical Sources")
    optimize_database(conn)
    trim_write_ahead_log(conn)
    return report


def _compile(
    conn: sqlite3.Connection, out_dir: Path, *, now: datetime, force: bool, timer: StageTimer
) -> CompileReport:
    settings = load_settings(conn)
    with timer.stage("prune"):
        prune(conn, now=now, retention_days=settings.retention_days)
    # One snapshot, so the Sources the Shrink Guard records are the ones that were scored,
    # also when one is disabled meanwhile. Only a TEMP table is written.
    with transaction(conn, begin="DEFERRED"):
        blocklists = list_sources(conn, enabled_only=True, role="blocklist")
        stale = stale_source_ids(blocklists, now=now, settings=settings)
        groups = load_groups(conn)
        with timer.stage("score"):
            create_scored_table(conn, now=now, settings=settings, groups=groups)
    staged: list[StagedOutput] = []
    try:
        with timer.stage("allowlist"):
            excluded = mark_allowlisted(
                conn,
                Allowlist([*operator_entries(conn), *builtin_entries(conn)]),
                home=Allowlist(mine_entries(conn)),
            )
            hit_count, hits = home_hits(conn, HOME_HITS_CAP)
        # `excluded` counts every excluded row, own-network entries included; the Allowlist
        # count operators see (CLI, dashboard) must name only Allowlist exclusions.
        allowlisted = excluded - hit_count
        with timer.stage("stats"):
            stats = compile_stats(conn, settings)
        sources = {source.id: source for source in list_sources(conn)}
        specs = list_outputs(conn)
        created = missing_directories(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        with timer.stage("outputs"):
            for spec in specs:
                staged.append(
                    stage_output(
                        conn,
                        spec,
                        out_dir,
                        generated_at=ts(now),
                        sources=sources,
                        settings=settings,
                    )
                )
        counts = {output.name: output.count for output in staged}
        rebaselined = rebaselined_outputs(specs, blocklists, groups)
        reasons = shrink_reasons(
            {spec.name: spec.last_count for spec in specs},
            counts,
            stale=len(stale),
            # Only Sources with data can be Stale, so only they count towards the ratio.
            enabled=sum(1 for source in blocklists if source.last_success_at is not None),
            settings=settings,
            rebaselined=rebaselined,
        )
        if reasons and not force:
            return CompileReport(
                "blocked", counts, tuple(reasons), allowlisted, stale, hit_count, hits, stats
            )
        feeds = {spec.name: feeding_sources(spec, blocklists) for spec in specs}
        grouping = {spec.name: scoring_groups(spec, blocklists, groups) for spec in specs}
        minimums = {spec.name: spec.min_lists for spec in specs}
        with timer.stage("publish"):
            for output in staged:
                output.tmp.replace(output.path)
            sync_directory(out_dir)
            # A folder this Compile created also needs its entry in the parent synced.
            for directory in created:
                sync_directory(directory.parent)
            # One transaction: the Shrink Guard's baseline (last_count) moves for every
            # Output together, or for none if the write fails.
            with transaction(conn):
                # The operator may have changed a minimum since ``specs`` was read. The next
                # Compile applies it, so that one must still skip the shrink check.
                unchanged = {
                    spec.name
                    for spec in list_outputs(conn)
                    if spec.min_lists == minimums.get(spec.name)
                }
                for output in staged:
                    record_published(
                        conn,
                        output.name,
                        output.count,
                        now=now,
                        sources=feeds[output.name],
                        groups=grouping[output.name] if output.name in unchanged else None,
                    )
        return CompileReport(
            "ok",
            counts,
            tuple(reasons),
            allowlisted,
            stale,
            hit_count,
            hits,
            stats,
            tuple(sorted(rebaselined)),
        )
    finally:
        # Blocked or failed: nothing is published. Published temp files are already gone.
        for output in staged:
            output.tmp.unlink(missing_ok=True)
        drop_scored_table(conn)
