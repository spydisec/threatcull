# SPDX-License-Identifier: AGPL-3.0-only
"""Source health: each Source's status, and which Sources are Stale or Frozen.

The Compile counts Stale Sources for the Shrink Guard; the dashboard, the Sources
page, the API and the CLI show the status and both states. They all ask this module
so the rules live in one place.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Literal

from threatcull.clock import ts
from threatcull.store.settings import Settings
from threatcull.store.sources import Source

FetchState = Literal["failed", "ok", "never fetched"]
SourceState = Literal["disabled", "failed", "Stale", "frozen", "ok", "never fetched"]


def fetch_state(source: Source) -> FetchState:
    """The outcome of ``source``'s Fetches, whether or not it is enabled.

    ``failed`` while the last Fetch left an error, else ``ok`` once a Fetch has
    succeeded, else ``never fetched``. The CLI lists this for disabled Sources too.
    """
    if source.last_error:
        return "failed"
    return "ok" if source.last_success_at else "never fetched"


def source_state(source: Source, *, now: datetime, settings: Settings) -> SourceState:
    """The one status the Sources page and the dashboard show for ``source``.

    The first match wins: ``disabled`` (the operator turned it off), ``failed``
    (the last Fetch left an error), ``Stale`` (a blocklist whose entries stopped
    counting, see ``stale_source_ids``), ``frozen`` (a Frozen Source with a successful
    Fetch, see ``is_frozen``), ``ok`` (a Fetch has succeeded) and ``never
    fetched``. A disabled Source never shows its Fetch outcome here; ask
    ``fetch_state`` for that.
    """
    if not source.enabled:
        return "disabled"
    state = fetch_state(source)
    blocklist = source.role == "blocklist"
    if state == "ok" and blocklist and stale_source_ids([source], now=now, settings=settings):
        return "Stale"
    if state == "ok" and is_frozen(source, now=now, settings=settings):
        return "frozen"
    return state


def stale_source_ids(
    sources: Sequence[Source], *, now: datetime, settings: Settings
) -> tuple[str, ...]:
    """Ids of ``sources`` whose last success is older than ``stale_after_hours``.

    A Source that never fetched successfully is not Stale: it has no Sightings,
    so it can't leave old data in the Outputs. Newly enabled Sources wait for
    the schedule (up to an hour) and must not block the Compile meanwhile; one
    that keeps failing shows as failing instead.
    """
    cutoff = ts(now - timedelta(hours=settings.stale_after_hours))
    return tuple(
        s.id for s in sources if s.last_success_at is not None and s.last_success_at < cutoff
    )


def is_frozen(source: Source, *, now: datetime, settings: Settings) -> bool:
    """True if ``source`` is a Frozen Source (#84).

    An enabled blocklist whose last Fetch succeeded but whose list has not gained
    or lost an Indicator for ``frozen_after_days``. Its Sightings still count:
    ThreatCull only warns, and the operator decides whether to disable it.
    Allowlists (vendor ranges change a few times a year) are never Frozen, and a
    failing Source shows as failing instead.
    """
    if not source.enabled or source.role != "blocklist" or source.last_error:
        return False
    if source.last_changed_at is None:
        return False
    return source.last_changed_at <= ts(now - timedelta(days=settings.frozen_after_days))


def frozen_source_ids(
    sources: Sequence[Source], *, now: datetime, settings: Settings
) -> tuple[str, ...]:
    """Ids of the Frozen Sources among ``sources``."""
    return tuple(s.id for s in sources if is_frozen(s, now=now, settings=settings))
