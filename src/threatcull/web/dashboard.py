# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard: ``build_dashboard`` assembles its context from view-models for
pipeline health, chart data, latest changes, the cleanup funnel and Source overlap.

The funnel and overlap bars are server-rendered SVG (the CSP forbids inline styles,
but SVG geometry attributes are fine). The Tier, category and trend charts are drawn
by the Chart.js island from the JSON ``chart_data`` builds.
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
from threatcull.health import frozen_source_ids, source_state, stale_source_ids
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
from threatcull.web.services import WebServices
from threatcull.web.status import run_status_context

FUNNEL_WIDTH = 1000


@dataclass(frozen=True, slots=True)
class FunnelStep:
    label: str
    value: int
    width: float  # bar length in FUNNEL_WIDTH units
    tone: str  # "in", "out" (removed by this step) or "keep"
    note: str


def funnel(stats: CompileStats) -> list[FunnelStep]:
    received = stats.listed + stats.rejected
    scale = FUNNEL_WIDTH / received if received else 0.0

    def step(label: str, value: int, tone: str, note: str) -> FunnelStep:
        return FunnelStep(label, value, max(value * scale, 2.0 if value else 0.0), tone, note)

    def share(value: int) -> str:
        return f"{value / received:.1%} of received" if received else ""

    return [
        step("Received from Sources", received, "in", "newest Fetch of each Source"),
        step("Rejected as invalid", stats.rejected, "out", share(stats.rejected)),
        step("Duplicates merged", stats.duplicates, "out", share(stats.duplicates)),
        step("Allowlisted", stats.allowlisted, "out", share(stats.allowlisted)),
        step("My network", stats.home, "out", share(stats.home)),
        step("Ranges left out", stats.ranges, "out", share(stats.ranges)),
        step("Unique Indicators kept", stats.published, "keep", share(stats.published)),
    ]


@dataclass(frozen=True, slots=True)
class SourceRow:
    name: str
    entries: int
    unique: int
    unique_share: float  # 0..1
    width: float  # entries bar, in 0..100 of the largest Source
    unique_width: float
    closest_text: str  # the Source sharing the most of these entries, "39% in IPsum", or "-"


def _closest_text(share: SourceShare, names: Mapping[str, str]) -> str:
    if share.closest is None or not share.entries:
        return "-"
    percent = 100 * share.closest_shared // share.entries  # rounded down: 100% means all
    return f"{percent or '<1'}% in {names.get(share.closest, share.closest)}"


def source_rows(stats: CompileStats, names: Mapping[str, str]) -> list[SourceRow]:
    largest = max((share.entries for share in stats.sources.values()), default=0)
    rows = [
        SourceRow(
            name=names.get(source_id, source_id),
            entries=share.entries,
            unique=share.unique,
            unique_share=share.unique / share.entries if share.entries else 0.0,
            width=100 * share.entries / largest if largest else 0.0,
            unique_width=100 * share.unique / largest if largest else 0.0,
            closest_text=_closest_text(share, names),
        )
        for source_id, share in stats.sources.items()
    ]
    return sorted(rows, key=lambda row: row.entries, reverse=True)


# ---- Pipeline health -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Health:
    tone: str  # "ok", "warn", "bad" or "off"
    label: str


def health(last_compile: Run | None, failing: int, stale: int, frozen: int = 0) -> Health:
    """The pipeline health badge: the last Compile first, then Sources needing attention.

    ``failing``, ``stale`` and ``frozen`` count enabled blocklists in those states;
    the caller takes them from ``threatcull.health``.
    """
    if last_compile is None:
        return Health("off", "No Compile yet")
    if last_compile.status == "failed":
        return Health("bad", "Last Compile failed")
    if last_compile.status == "blocked":
        return Health("warn", "Compile blocked by the Shrink Guard")
    if failing or stale or frozen:
        problems = [
            f"{failing} failing" if failing else "",
            f"{stale} Stale" if stale else "",
            f"{frozen} frozen" if frozen else "",
        ]
        return Health("warn", "Sources need attention: " + ", ".join(p for p in problems if p))
    if last_compile.status == "running":
        return Health("warn", "Compile running")
    return Health("ok", "Pipeline healthy")


# ---- Latest changes --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SourceChange:
    name: str
    status: str
    added: int
    removed: int
    at: str | None


def source_changes(fetches: Sequence[Run], names: Mapping[str, str]) -> list[SourceChange]:
    """The newest Fetch of each Source in ``names`` (``fetches`` newest first).

    A ``not_modified`` Fetch confirms the list the Fetch before it brought, so an
    ``ok`` Fetch right before it (any number of unchanged Fetches back) shows instead.
    """
    newest: dict[str, SourceChange] = {}
    settled: set[str] = set()
    for run in fetches:
        source_id = run.source_id
        if source_id is None or source_id not in names or source_id in settled:
            continue
        if source_id in newest and run.status != "ok":
            if run.status != "not_modified":
                settled.add(source_id)
            continue
        counts = run.fetch_counts
        newest[source_id] = SourceChange(
            names[source_id], run.status, counts.added, counts.removed, run.finished_at
        )
        if run.status != "not_modified":
            settled.add(source_id)
    return sorted(newest.values(), key=lambda c: (-(c.added + c.removed), c.name))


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


# ---- Chart data (drawn by the Chart.js island) -------------------------------------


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
    high = [stats.tiers.get("high", 0) for _, stats in points]
    return {
        "labels": [label_for(run.started_at, label) for run, _ in points],
        "ip": ip,
        "domain": domain,
        "high": high,
        "delta": {"ip": _delta(ip), "domain": _delta(domain), "high": _delta(high)},
    }


def label_for(stamp: str, style: str) -> str:
    moment = local(stamp)
    return moment.strftime("%H:%M") if style == "time" else moment.strftime("%b %d")


def chart_data(stats: CompileStats, history: Sequence[Run], *, now: datetime) -> dict[str, Any]:
    """``history``: finished Compiles with stats, oldest first, covering 30 days."""
    points = [(run, s) for run in history if (s := run.compile_stats)]
    day_start = (now - timedelta(hours=24)).isoformat()
    last_24h = [(run, s) for run, s in points if run.started_at >= day_start]
    by_day: dict[str, tuple[Run, CompileStats]] = {}
    for run, s in points:
        by_day[local(run.started_at).date().isoformat()] = (run, s)  # the day's last Compile wins
    domain_categories = stats.categories.get("domain", {})
    categories = domain_categories or stats.categories.get("ip", {})
    ordered = sorted(categories.items(), key=lambda item: -item[1])
    ip_tiers = [stats.kinds.get("ip", {}).get(t, 0) for t in TIERS]
    domain_tiers = [stats.kinds.get("domain", {}).get(t, 0) for t in TIERS]
    tier_kind = "IPs" if any(ip_tiers) or not any(domain_tiers) else "domains"
    tier_values = ip_tiers if tier_kind == "IPs" else domain_tiers
    return {
        "tiers": {
            "labels": list(TIERS),
            "ip": ip_tiers,
            "domain": domain_tiers,
            "kind": tier_kind,
            "values": tier_values,
            "total": sum(tier_values),
        },
        "categories": {
            "title": "Domain categories" if domain_categories else "IP categories",
            "keys": [name for name, _ in ordered],
            "labels": [CATEGORY_LABELS.get(name, name) for name, _ in ordered],
            "values": [value for _, value in ordered],
        },
        "day": _series(last_24h, "time"),
        "month": _series(list(by_day.values()), "date"),
    }


# ---- The whole page -------------------------------------------------------------


def build_dashboard(
    conn: sqlite3.Connection, services: WebServices, now: datetime
) -> dict[str, Any]:
    """The context ``dashboard.html`` and ``_dashboard_body.html`` render, as of ``now``.

    The Source tiles count enabled blocklists. Each one's ``health.source_state``
    gives the failing and waiting counts, so the tile and the health badge show
    the same failing number.
    """
    settings = load_settings(conn)
    sources = list_sources(conn)
    names = {source.id: source.name for source in sources}
    blocklists = [s for s in sources if s.enabled and s.role == "blocklist"]
    stale = len(stale_source_ids(blocklists, now=now, settings=settings))
    frozen = len(frozen_source_ids(blocklists, now=now, settings=settings))
    states = Counter(source_state(s, now=now, settings=settings) for s in blocklists)
    failing = states["failed"]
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
    context: dict[str, Any] = {
        "enabled_blocklist_count": len(blocklists),
        "failing_count": failing,
        "stale_count": stale,
        "frozen_count": frozen,
        "waiting_count": states["never fetched"],
        "allowlist_count": sum(1 for s in sources if s.role == "allowlist"),
        "last_compile": last_compile,
        "health": health(last_compile, failing, stale, frozen=frozen),
        "home_alerts": home_alerts,
        "home_hit_count": home_compile.compile_counts.home_hits if home_compile else 0,
        "outputs": outputs,
        "output_changes": output_changes(outputs, history),
        "source_changes": source_changes(recent_fetches(conn), {s.id: s.name for s in blocklists}),
        "scheduler_on": scheduler is not None,
        "next_compile_at": ts(next_run) if next_run is not None else None,
        "refreshed_at": ts(now),
        "storage": storage_bytes(services.data_dir),
        "stats": stats,
        **run_status_context(conn, services),
    }
    if stats is not None:
        context.update(
            {
                "stats_at": history[-1].finished_at,
                "funnel": funnel(stats),
                "funnel_width": FUNNEL_WIDTH,
                "source_rows": source_rows(stats, names),
                "chart_data": chart_data(stats, history, now=now),
                "tier_high": settings.tier_high,
                "tier_medium": settings.tier_medium,
            }
        )
    return context
