# SPDX-License-Identifier: AGPL-3.0-only
"""Shrink Guard: the reasons a Compile must keep the previous Outputs.

The guard blocks a Compile when too many enabled blocklist Sources are Stale, or
when an Output would shrink by more than ``max_shrink`` against the count it last
published. An Output that lost a feeding Source since then is rebaselined: the
operator disabled that Source, so its smaller count is the new normal and the
guard skips the shrink check for it once.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set

from threatcull.store.outputs import OutputSpec
from threatcull.store.settings import Settings
from threatcull.store.sources import Source


def feeding_sources(spec: OutputSpec, blocklists: Sequence[Source]) -> frozenset[str]:
    """Enabled blocklist Sources whose kind and category can put Indicators in ``spec``."""
    return frozenset(
        s.id for s in blocklists if s.kind == spec.kind and s.category in spec.categories
    )


def rebaselined_outputs(specs: Sequence[OutputSpec], blocklists: Sequence[Source]) -> set[str]:
    """Outputs that lost a feeding Source since they were last published.

    The operator (or a Catalog update) disabled that Source, so a
    smaller Output is the intended new baseline, not an upstream failure.
    """
    return {
        spec.name
        for spec in specs
        if spec.last_sources is not None and spec.last_sources - feeding_sources(spec, blocklists)
    }


def shrink_reasons(
    previous: Mapping[str, int | None],
    new: Mapping[str, int],
    *,
    stale: int,
    enabled: int,
    settings: Settings,
    rebaselined: Set[str] = frozenset(),
) -> list[str]:
    """Why the Shrink Guard blocks this Compile; an empty list lets it publish.

    ``previous`` maps each Output to the count it last published (None before its
    first publish), ``new`` to the count this Compile staged. ``stale`` of the
    ``enabled`` blocklist Sources with data are Stale. Outputs in ``rebaselined``
    skip the shrink check.
    """
    reasons: list[str] = []
    if enabled and stale / enabled > settings.max_stale_ratio:
        reasons.append(
            f"{stale} of {enabled} enabled blocklist Sources are Stale "
            f"(limit {settings.max_stale_ratio:.0%})"
        )
    for name, count in new.items():
        if name in rebaselined:
            continue
        before = previous.get(name)
        if before and count < before * (1 - settings.max_shrink):
            reasons.append(
                f"Output {name} would shrink from {before:,} to {count:,} "
                f"(limit {settings.max_shrink:.0%})"
            )
    return reasons
