# SPDX-License-Identifier: AGPL-3.0-only
"""The pipeline: Fetch the Sources, then Compile the Outputs.

The CLI ``run`` command and the web app's PipelineRunner both run it through
:func:`run_pipeline`, so the order of the steps and the rule that a failed Fetch
does not stop the Compile live in one place.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from threatcull.clock import utcnow
from threatcull.compiling import CompileReport, compile_outputs
from threatcull.fetcher import Fetcher
from threatcull.fetching import FetchOutcome, fetch_all


@dataclass(frozen=True, slots=True)
class PipelineReport:
    """What one pipeline run did: each Source's Fetch, then the Compile."""

    fetches: tuple[FetchOutcome, ...]
    compile: CompileReport

    @property
    def failed_sources(self) -> tuple[str, ...]:
        return failed_sources(self.fetches)


def failed_sources(fetches: Sequence[FetchOutcome]) -> tuple[str, ...]:
    """The ids of the Sources whose Fetch failed, in Fetch order."""
    return tuple(outcome.source_id for outcome in fetches if outcome.status == "failed")


def run_pipeline(
    conn: sqlite3.Connection,
    out_dir: Path,
    fetcher: Fetcher | None,
    *,
    force: bool = False,
    source_ids: Sequence[str] | None = None,
    clock: Callable[[], datetime] = utcnow,
    on_fetched: Callable[[tuple[FetchOutcome, ...]], None] | None = None,
) -> PipelineReport:
    """Fetch every enabled Source (or only ``source_ids``), then Compile every Output.

    The Compile runs even after failed Fetches: a Source whose Fetch failed keeps
    its previous Sightings, so the Outputs still list them. ``fetcher=None``
    skips the Fetch and only Compiles. ``force`` publishes a Compile the Shrink
    Guard blocks.

    Each step reads ``clock`` when it starts, so the Compile's Run begins after
    the Fetches end. ``on_fetched`` gets the Fetch outcomes before the Compile
    starts, so a caller can report them even when the Compile raises. A Compile
    exception propagates after compile_outputs has recorded the failed Run;
    fetch_all raises PolicyError when ``source_ids`` names a disabled Source.
    """
    fetches: tuple[FetchOutcome, ...] = ()
    if fetcher is not None:
        fetches = tuple(fetch_all(conn, fetcher, now=clock(), source_ids=source_ids))
        if on_fetched is not None:
            on_fetched(fetches)
    report = compile_outputs(conn, out_dir, now=clock(), force=force)
    return PipelineReport(fetches, report)
