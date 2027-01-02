# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard's flow picture: what the Sources listed, what was removed, what is left.

``flow`` does the arithmetic and the geometry; the template draws it as SVG, because the
CSP forbids inline styles but allows SVG geometry attributes. Sources are grouped by
kind, so the picture has at most two inputs and three results however many there are.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from threatcull.store.runs import CompileStats

WIDTH = 1126
BAR = 10  # width of the upright bars the ribbons join
_IN_X, _MID_X, _OUT_X = 190, 485, 780
_GAP = 44  # between two stacked nodes, room for their labels
_MID_LABEL = 72  # above and below the middle bar, for its number and name
_LINE = 17
_FULL = 92  # node height for everything that came in
_SMALLEST = 10
_POWER = 0.35  # compresses the scale, so a small flow next to a large one stays visible
_SMALLEST_PERCENT = 2


@dataclass(frozen=True, slots=True)
class FlowNode:
    value: int
    label: str
    tone: str  # "domain", "ip", "all" or "out" (removed)
    notes: tuple[str, ...]  # further label lines
    x: int
    y: float
    height: float
    ribbon: str  # SVG path between this node and the middle bar
    percent: float  # bar length on narrow screens

    @property
    def middle(self) -> float:
        return self.y + self.height / 2

    @property
    def name(self) -> str:
        return self.label.partition(": ")[0]

    @property
    def detail(self) -> str:
        """Everything the label says after the name, on one line."""
        return " ".join(text for text in (self.label.partition(": ")[2], *self.notes) if text)


@dataclass(frozen=True, slots=True)
class Flow:
    total: int  # valid entries the Sources listed
    invalid: int
    inputs: list[FlowNode]
    results: list[FlowNode]
    height: float
    mid_y: float
    mid_height: float
    width: int = WIDTH
    bar: int = BAR
    mid_x: int = _MID_X

    @property
    def summary(self) -> str:
        """The picture in words, for screen readers."""
        inputs = ", ".join(f"{node.value:,} {node.label}" for node in self.inputs)
        results = ", ".join(
            f"{node.value:,} {node.name}" + (f" ({node.detail})" if node.detail else "")
            for node in self.results
        )
        return f"{self.total:,} valid entries, {inputs}. Result: {results}"


@dataclass(frozen=True, slots=True)
class _Part:
    value: int
    label: str
    tone: str
    notes: tuple[str, ...] = ()


def _plural(count: int, noun: str) -> str:
    return f"{count:,} {noun}{'' if count == 1 else 's'}"


def _inputs(stats: CompileStats, source_kinds: Mapping[str, str]) -> list[_Part]:
    entries = {"domain": 0, "ip": 0}
    lists = {"domain": 0, "ip": 0}
    for source_id, share in stats.sources.items():
        kind = stats.source_kinds.get(source_id) or source_kinds.get(source_id)
        if kind is None:  # deleted since this Compile: nobody knows what it listed
            return [_Part(stats.listed, f"from {_plural(len(stats.sources), 'list')}", "all")]
        entries[kind] += share.entries
        lists[kind] += 1
    parts = [
        _Part(entries["domain"], f"from {_plural(lists['domain'], 'domain list')}", "domain"),
        _Part(entries["ip"], f"from {_plural(lists['ip'], 'IP list')}", "ip"),
    ]
    if entries["domain"] + entries["ip"] != stats.listed:  # a Run from before the split
        return [_Part(stats.listed, "from your lists", "all")]
    return [part for part in parts if part.value]


def _removed(stats: CompileStats) -> _Part:
    counts = [
        (stats.duplicates, _plural(stats.duplicates, "duplicate")),
        (stats.allowlisted, f"{stats.allowlisted:,} allowlisted"),
        (stats.home, f"{stats.home:,} in My network"),
        (stats.ranges, f"{_plural(stats.ranges, 'range')} left out"),
    ]
    untiered = stats.unique - stats.published - stats.allowlisted - stats.home - stats.ranges
    counts.append((untiered, f"{untiered:,} without a Tier"))
    reasons = [text for count, text in counts if count > 0]
    lines = [", ".join(reasons[i : i + 2]) for i in range(1, len(reasons), 2)]
    first = f"removed: {reasons[0]}" if reasons else "removed"
    lines = [first, *lines]
    lines = [f"{line}," for line in lines[:-1]] + lines[-1:]
    return _Part(stats.listed - stats.published, lines[0], "out", tuple(lines[1:]))


def _results(stats: CompileStats) -> list[_Part]:
    if stats.kinds:
        kept = [
            _Part(stats.kept("domain"), "domains to block", "domain"),
            _Part(stats.kept("ip"), "IPs to block", "ip"),
        ]
    else:  # Runs recorded before the kinds were counted
        kept = [_Part(stats.published, "entries to block", "all")]
    return [part for part in [*kept, _removed(stats)] if part.value]


def _share(value: int, total: int) -> float:
    return float((value / total) ** _POWER)


def _ribbon(start: tuple[int, float, float], end: tuple[int, float, float]) -> str:
    """A band from one bar edge to another; each end is its x, top and height."""
    (x0, y0, h0), (x1, y1, h1) = start, end
    mid = (x0 + x1) / 2
    return (
        f"M{x0} {y0:.1f}C{mid} {y0:.1f} {mid} {y1:.1f} {x1} {y1:.1f}"
        f"V{y1 + h1:.1f}C{mid} {y1 + h1:.1f} {mid} {y0 + h0:.1f} {x0} {y0 + h0:.1f}Z"
    )


def _stack(heights: Sequence[float]) -> float:
    return sum(heights) + _GAP * (len(heights) - 1)


def flow(stats: CompileStats, source_kinds: Mapping[str, str]) -> Flow | None:
    """The picture for ``stats``, or None when the Sources listed nothing valid.

    ``source_kinds`` holds today's kinds, for a Run that did not record its own.
    """
    total = stats.listed
    if not total:
        return None
    inputs, results = _inputs(stats, source_kinds), _results(stats)
    in_heights = [max(_SMALLEST, _share(p.value, total) * _FULL) for p in inputs]
    out_heights = [max(_SMALLEST, _share(p.value, total) * _FULL) for p in results]
    bar = sum(out_heights)
    notes = _LINE * max(len(p.notes) for p in results)
    height = max(_stack(out_heights) + _GAP + notes, _stack(in_heights) + _GAP, bar + _MID_LABEL)
    mid_y = (height - bar) / 2 + 12

    def nodes(parts: list[_Part], heights: list[float], *, left: bool) -> list[FlowNode]:
        x = _IN_X if left else _OUT_X
        y = (height - _stack(heights) - (0 if left else notes)) / 2
        scale = bar / sum(heights)  # the ribbons meet the middle bar edge to edge
        joined = mid_y
        placed = []
        for part, size in zip(parts, heights, strict=True):
            slot = size * scale
            path = (
                _ribbon((x + BAR, y, size), (_MID_X, joined, slot))
                if left
                else _ribbon((_MID_X + BAR, joined, slot), (x, y, size))
            )
            percent = max(_SMALLEST_PERCENT, 100 * part.value / total)
            placed.append(
                FlowNode(part.value, part.label, part.tone, part.notes, x, y, size, path, percent)
            )
            y += size + _GAP
            joined += slot
        return placed

    return Flow(
        total=total,
        invalid=stats.rejected,
        inputs=nodes(inputs, in_heights, left=True),
        results=nodes(results, out_heights, left=False),
        height=height,
        mid_y=mid_y,
        mid_height=bar,
    )
