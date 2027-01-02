# SPDX-License-Identifier: AGPL-3.0-only
"""Render an Output in one Format, headed by attribution for every contributing Source."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from threatcull.outputs.formats import FORMATS, LINE_FORMATS, OutputFormat
from threatcull.policy.scoring import ScoredIndicator


@dataclass(frozen=True, slots=True)
class Attribution:
    name: str
    url: str  # the feed URL as source_urls.public_url shows it


@dataclass(frozen=True, slots=True)
class RenderContext:
    output_name: str
    generated_at: str
    attributions: tuple[Attribution, ...]
    source_names: Mapping[str, str]


def head(fmt: OutputFormat, ctx: RenderContext, count: int) -> str:
    """Everything before the first entry; needs the final count and attributions."""
    if fmt == "csv":
        return _csv_row(
            ["indicator", "kind", "score", "tier", "sources", "first_seen", "last_seen"]
        )
    if fmt == "json":
        document = {
            "output": ctx.output_name,
            "generated_at": ctx.generated_at,
            "count": count,
            "attribution": [{"name": a.name, "url": a.url} for a in ctx.attributions],
        }
        # Reopen the object after "attribution" so the indicators array can be streamed.
        return json.dumps(document, indent=2).removesuffix("\n}") + ',\n  "indicators": ['
    prefix = FORMATS[fmt].comment_prefix
    if prefix is None:
        return ""
    lines = [f"{prefix} {line}" for line in _header(ctx, count)]
    if fmt == "rpz":
        serial = int(datetime.fromisoformat(ctx.generated_at).timestamp())
        lines += [
            "$TTL 300",
            f"@ IN SOA localhost. hostmaster.localhost. {serial} 3600 600 86400 300",
            "@ IN NS localhost.",
        ]
    return "".join(f"{line}\n" for line in lines)


def line(fmt: OutputFormat, value: str) -> str:
    """One Indicator's text in a format that needs only its value (``LINE_FORMATS``)."""
    _refuse_line_breaks(value)
    template = FORMATS[fmt].line_template
    if template is None:
        raise KeyError(f"{fmt} entries need more than the value")
    return template.format(value)


def _refuse_line_breaks(value: str) -> None:
    if "\n" in value or "\r" in value:
        # normalize() refuses these; never let one become extra rules in a feed.
        raise ValueError(f"refusing to publish a value with a line break: {value!r}")


def entry(fmt: OutputFormat, item: ScoredIndicator, ctx: RenderContext, index: int) -> str:
    """One Indicator's text; ``index`` is its 0-based position in the Output."""
    if fmt in LINE_FORMATS:
        return line(fmt, item.value)
    _refuse_line_breaks(item.value)
    names = [ctx.source_names.get(source_id, source_id) for source_id in item.source_ids]
    if fmt == "csv":
        # One line per entry, whatever a Source is called: ``entry_start`` relies on it.
        names = [" ".join(name.splitlines()) for name in names]
        return _csv_row(
            [
                item.value,
                item.kind,
                item.score,
                item.tier,
                ";".join(names),
                item.first_seen,
                item.last_seen,
            ]
        )
    record = {
        "indicator": item.value,
        "kind": item.kind,
        "score": item.score,
        "tier": item.tier,
        "sources": names,
        "first_seen": item.first_seen,
        "last_seen": item.last_seen,
    }
    text = json.dumps(record, indent=2).replace("\n", "\n    ")
    return f"{',' if index else ''}\n    {text}"


def entry_start(fmt: OutputFormat, value: str) -> str:
    """The text that stands in a published file exactly when ``value`` has an entry there.

    It starts at a line break, so neither a header line nor a longer value matches. A format
    without header lines has its first entry at the start of the file, with no line break.
    """
    if fmt in LINE_FORMATS:
        return f"\n{line(fmt, value)}"
    _refuse_line_breaks(value)
    if fmt == "csv":
        return f"\n{value},"
    return f'\n      "indicator": {json.dumps(value)},'


def tail(fmt: OutputFormat, count: int) -> str:
    """Everything after the last entry."""
    if fmt != "json":
        return ""
    return "\n  ]\n}\n" if count else "]\n}\n"


def _header(ctx: RenderContext, count: int) -> list[str]:
    return [
        f"ThreatCull output: {ctx.output_name}",
        f"Generated: {ctx.generated_at}",
        f"Entries: {count}",
        "Sources:",
        *(f"  - {a.name} | {a.url}" for a in ctx.attributions),
    ]


def _csv_row(row: Sequence[object]) -> str:
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerow(row)
    return buffer.getvalue()
