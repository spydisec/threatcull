# SPDX-License-Identifier: AGPL-3.0-only
"""Source health: which Sources are Stale and which are Frozen.

The Compile counts Stale Sources for the Shrink Guard; the dashboard, the API and
the CLI show both states. They all ask this module so the rules live in one place.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta

from threatcull.clock import ts
from threatcull.store.settings import Settings
from threatcull.store.sources import Source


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
