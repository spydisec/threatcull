# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard: ``build_dashboard`` assembles its context from view-models for
pipeline health, the flow picture, Confidence Tiers, trends, Sources and Outputs.

The flow picture (``web.flow``) and the Tier bars are server-rendered SVG: the CSP forbids
inline styles, but SVG geometry attributes are fine. The trend charts are drawn by the
Chart.js island from the JSON ``chart_data`` builds.
"""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from threatcull.clock import local, ts
from threatcull.datadir import storage_bytes
from threatcull.health import source_state, stale_source_ids
from threatcull.store.outputs import OutputSpec, list_outputs
from threatcull.store.runs import (
    CompileStats,
    Run,
    SourceShare,
    compile_history,
    last_run,
    recent_fetches,
)
from threatcull.store.settings import load_settings
from threatcull.store.sources import list_sources
from threatcull.tiers import TIERS
from threatcull.web.flow import flow
from threatcull.web.services import WebServices
from threatcull.web.status import run_status_context

TABLE_ROWS = 10  # rows each dashboard table shows before it links to the full page


# ---- Confidence Tiers ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TierSegment:
    tier: str
    value: int
    x: float  # percent of the bar
    width: float


@dataclass(frozen=True, slots=True)
class TierBar:
    label: str
    segments: list[TierSegment]


_SMALLEST_SEGMENT = 1.2  # percent, so a Tier with few entries stays visible


def _tier_bar(label: str, counts: Mapping[str, int]) -> TierBar:
    total = sum(counts.values())
    sizes = {
        tier: max(_SMALLEST_SEGMENT, 100 * counts.get(tier, 0) / total) if counts.get(tier) else 0.0
        for tier in TIERS
    }
    scale = 100 / sum(sizes.values())
    x = 0.0
    segments = []
    for tier in TIERS:
        width = sizes[tier] * scale
        segments.append(TierSegment(tier, counts.get(tier, 0), x, width))
        x += width
    return TierBar(label, segments)


def tier_bars(stats: CompileStats) -> list[TierBar]:
    """One bar per kind that has entries; one for everything in Runs without the kinds."""
    if not stats.kinds:
        return [_tier_bar("All", stats.tiers)] if stats.published else []
    return [
        _tier_bar(label, stats.kinds[kind])
        for kind, label in (("ip", "IPs"), ("domain", "Domains"))
        if stats.kept(kind)
    ]


# ---- Pipeline health -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Health:
    tone: str  # "ok", "warn", "bad" or "off"
    label: str


def problem_text(failing: int, stale: int, frozen: int) -> str:
    """``1 failing, 2 Stale``: the Source problems there are, or an empty string."""
    counts = ((failing, "failing"), (stale, "Stale"), (frozen, "frozen"))
    return ", ".join(f"{count} {name}" for count, name in counts if count)


def health(
    last_compile: Run | None,
    failing: int,
    stale: int,
    frozen: int = 0,
    *,
    run_failed: bool = False,
) -> Health:
    """The pipeline health badge: the last Compile first, then Sources needing attention.

    ``failing``, ``stale`` and ``frozen`` count enabled blocklists in those states;
    the caller takes them from ``threatcull.health``. ``run_failed`` is a run that ended
    in an error, which may stop it before its Compile leaves a record.
    """
    compile_failed = last_compile is not None and last_compile.status == "failed"
    if compile_failed or run_failed:
        return Health("bad", "Last Compile failed" if compile_failed else "Last run failed")
    if last_compile is None:
        return Health("off", "No Compile yet")
    if last_compile.status == "blocked":
        return Health("warn", "Compile blocked by the Shrink Guard")
    if problems := problem_text(failing, stale, frozen):
        return Health("warn", f"Sources need attention: {problems}")
    if last_compile.status == "running":
        return Health("warn", "Compile running")
    return Health("ok", "Pipeline healthy")


# ---- Sources and Outputs -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SourceChange:
    status: str
    added: int
    removed: int
    at: str | None


def source_changes(fetches: Sequence[Run]) -> dict[str, SourceChange]:
    """The newest Fetch of each Source, by Source id (``fetches`` newest first).

    A ``not_modified`` Fetch confirms the list the Fetch before it brought, so the
    change an ``ok`` Fetch right before it made (any number of unchanged Fetches back)
    shows instead, with the time of the newest Fetch.
    """
    newest: dict[str, SourceChange] = {}
    settled: set[str] = set()
    for run in fetches:
        source_id = run.source_id
        if source_id is None or source_id in settled:
            continue
        if source_id in newest and run.status != "ok":
            if run.status != "not_modified":
                settled.add(source_id)
            continue
        counts = run.fetch_counts
        confirmed = newest.get(source_id)
        at = confirmed.at if confirmed else run.finished_at
        newest[source_id] = SourceChange(run.status, counts.added, counts.removed, at)
        if run.status != "not_modified":
            settled.add(source_id)
    return newest


@dataclass(frozen=True, slots=True)
class SourceRow:
    name: str
    state: str  # "failed", "Stale", "frozen", "ok" or "never fetched"
    entries: int | None  # None: this Source had no part in the Compile shown
    unique_share: float | None  # 0..1
    closest_text: str  # the Source sharing the most of these entries, "39% in IPsum", or "-"
    change: SourceChange | None


_PROBLEMS = ("failed", "Stale", "frozen")  # the order they are listed in


def _closest_text(share: SourceShare, names: Mapping[str, str]) -> str:
    if share.closest is None or not share.entries:
        return "-"
    percent = 100 * share.closest_shared // share.entries  # rounded down: 100% means all
    return f"{percent or '<1'}% in {names.get(share.closest, share.closest)}"


def source_rows(
    stats: CompileStats,
    names: Mapping[str, str],
    states: Mapping[str, str],
    changes: Mapping[str, SourceChange],
) -> list[SourceRow]:
    """A row for each Source in ``states``: problems first, then the largest lists."""
    rows = []
    for source_id, state in states.items():
        share = stats.sources.get(source_id)
        rows.append(
            SourceRow(
                name=names.get(source_id, source_id),
                state=state,
                entries=share.entries if share else None,
                unique_share=share.unique / share.entries if share and share.entries else None,
                closest_text=_closest_text(share, names) if share else "-",
                change=changes.get(source_id),
            )
        )

    def order(row: SourceRow) -> tuple[int, int, str]:
        problem = _PROBLEMS.index(row.state) if row.state in _PROBLEMS else len(_PROBLEMS)
        return problem, -(row.entries or 0), row.name

    return sorted(rows, key=order)


@dataclass(frozen=True, slots=True)
class OutputChange:
    name: str
    count: int | None
    change: int | None  # since the previous finished Compile


def output_changes(outputs: Sequence[OutputSpec], compiles: Sequence[Run]) -> list[OutputChange]:
    """``compiles``: finished Compiles, oldest first."""
    now = compiles[-1].compile_counts.outputs if compiles else {}
    before = compiles[-2].compile_counts.outputs if len(compiles) > 1 else {}
    rows = []
    for spec in outputs:
        count = now.get(spec.name, spec.last_count)
        previous = before.get(spec.name)
        change = count - previous if count is not None and previous is not None else None
        rows.append(OutputChange(spec.name, count, change))
    return rows


# ---- Trend charts (drawn by the Chart.js island) -------------------------------------


CATEGORY_LABELS = {
    "malicious": "Malicious",
    "c2": "C2",
    "scanner": "Scanners",
    "phishing": "Phishing",
    "spam": "Spam / scam",
    "ads_tracking": "Ads / tracking",
    "infrastructure": "Infrastructure",
}


def _delta(values: Sequence[int | None]) -> int | None:
    known = [value for value in values if value is not None]
    return known[-1] - known[0] if len(known) > 1 else None


def _series(points: Sequence[tuple[Run, CompileStats]], label: str) -> dict[str, Any]:
    def kept(stats: CompileStats, kind: str) -> int | None:
        return stats.kept(kind) if stats.kinds else None

    ip = [kept(stats, "ip") for _, stats in points]
    domain = [kept(stats, "domain") for _, stats in points]
    return {
        "labels": [label_for(run.started_at, label) for run, _ in points],
        "ip": ip,
        "domain": domain,
        "delta": {"ip": _delta(ip), "domain": _delta(domain)},
    }


def label_for(stamp: str, style: str) -> str:
    moment = local(stamp)
    return moment.strftime("%H:%M") if style == "time" else moment.strftime("%b %d")


def chart_data(history: Sequence[Run], *, now: datetime) -> dict[str, Any]:
    """``history``: finished Compiles with stats, oldest first, covering 30 days."""
    points = [(run, s) for run in history if (s := run.compile_stats)]
    day_start = (now - timedelta(hours=24)).isoformat()
    last_24h = [(run, s) for run, s in points if run.started_at >= day_start]
    by_day: dict[str, tuple[Run, CompileStats]] = {}
    for run, s in points:
        by_day[local(run.started_at).date().isoformat()] = (run, s)  # the day's last Compile wins
    return {
        "day": _series(last_24h, "time"),
        "month": _series(list(by_day.values()), "date"),
    }


_POINTS_FOR_A_LINE = 2


def trend_view(data: Mapping[str, Any]) -> dict[str, Any]:
    """Which periods can draw a line, which one shows first, and the kinds they chart."""
    ready = [key for key in ("month", "day") if len(data[key]["labels"]) >= _POINTS_FOR_A_LINE]
    kinds = [
        (kind, label)
        for kind, label in (("ip", "IPs"), ("domain", "Domains"))
        if any(data["month"][kind]) or any(data["day"][kind])
    ]
    return {"ready": ready, "first": ready[0] if ready else None, "kinds": kinds}


# ---- The whole page -------------------------------------------------------------


def build_dashboard(
    conn: sqlite3.Connection, services: WebServices, now: datetime
) -> dict[str, Any]:
    """The context ``dashboard.html`` and ``_dashboard_body.html`` render, as of ``now``.

    The Source numbers count enabled blocklists. Each one's ``health.source_state``
    gives the failing and waiting counts, so the table and the health badge show
    the same failing number.
    """
    settings = load_settings(conn)
    sources = list_sources(conn)
    names = {source.id: source.name for source in sources}
    blocklists = [s for s in sources if s.enabled and s.role == "blocklist"]
    stale_ids = set(stale_source_ids(blocklists, now=now, settings=settings))
    fetched = {s.id: source_state(s, now=now, settings=settings) for s in blocklists}
    states = {
        source_id: "Stale" if state == "ok" and source_id in stale_ids else state
        for source_id, state in fetched.items()
    }
    counted = Counter(states.values())  # each Source once, so the parts add up
    problem_counts = (counted["failed"], counted["Stale"], counted["frozen"])
    scheduler = services.scheduler
    next_run = scheduler.next_compile_at() if scheduler is not None else None
    last_compile = last_run(conn, "compile")
    # A failed Compile records no own-network hits; the alert must show the last
    # Compile that actually finished (ok or blocked), not go dark behind a failure.
    home_compile = last_run(conn, "compile", statuses=("ok", "blocked"))
    home_alerts = [
        (hit.value, ", ".join(names.get(sid, sid) for sid in hit.source_ids))
        for hit in (home_compile.home_hits if home_compile else ())
    ]
    # A blocked Compile published nothing: the numbers show what devices are served.
    history = [
        run
        for run in compile_history(conn, since=ts(now - timedelta(days=30)))
        if run.status == "ok"
    ]
    stats = history[-1].compile_stats if history else None
    outputs = list_outputs(conn)
    last_result = services.runner.last_result
    context: dict[str, Any] = {
        "enabled_blocklist_count": len(blocklists),
        "attention_count": sum(state in _PROBLEMS for state in states.values()),
        "waiting_count": counted["never fetched"],
        "last_compile": last_compile,
        "problems": problem_text(*problem_counts),
        "health": health(
            last_compile,
            *problem_counts,
            run_failed=last_result is not None and last_result.status == "failed",
        ),
        "home_alerts": home_alerts,
        "home_hit_count": home_compile.compile_counts.home_hits if home_compile else 0,
        "outputs": outputs,
        "output_rows": list(zip(outputs, output_changes(outputs, history), strict=True)),
        "table_rows": TABLE_ROWS,
        "scheduler_on": scheduler is not None,
        "next_compile_at": ts(next_run) if next_run is not None else None,
        "refreshed_at": ts(now),
        "storage": storage_bytes(services.data_dir),
        "stats": stats,
        **run_status_context(conn, services),
    }
    if stats is not None:
        charts = chart_data(history, now=now)
        context.update(
            {
                "stats_at": history[-1].finished_at,
                "flow": flow(stats, {source.id: source.kind for source in sources}),
                "tier_bars": tier_bars(stats),
                "source_rows": source_rows(
                    stats, names, states, source_changes(recent_fetches(conn))
                ),
                "chart_data": charts,
                "trend": trend_view(charts),
                "tier_high": settings.tier_high,
                "tier_medium": settings.tier_medium,
            }
        )
    return context
