# SPDX-License-Identifier: AGPL-3.0-only
"""Shrink Guard: the reasons a Compile must keep the previous Outputs.

The guard blocks a Compile when too many enabled blocklist Sources are Stale, or
when an Output would shrink by more than ``max_shrink`` against the count it last
published. The guard skips the shrink check once for an Output whose smaller count is
the new normal: a Source was disabled, or lists now count as one, or the minimum
changed. That Output is rebaselined.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence, Set

from threatcull.store.outputs import OutputSpec
from threatcull.store.settings import Settings
from threatcull.store.sources import Source


def feeding_sources(spec: OutputSpec, blocklists: Sequence[Source]) -> frozenset[str]:
    """Enabled blocklist Sources whose kind and category can put Indicators in ``spec``.

    A Source that never fetched has no Indicators, so losing it can't shrink an Output.
    """
    return frozenset(
        s.id
        for s in blocklists
        if s.kind == spec.kind and s.category in spec.categories and s.last_success_at is not None
    )


def scoring_groups(
    spec: OutputSpec, blocklists: Sequence[Source], groups: Mapping[str, str]
) -> dict[str, str]:
    """Group labels of the enabled blocklist Sources that affect the scores in ``spec``.

    Every category counts: a Source outside the Output's categories still adds to the
    score of an Indicator that another Source puts in the Output. A Source that never
    fetched adds nothing.
    """
    return {
        s.id: groups[s.id]
        for s in blocklists
        if s.kind == spec.kind and s.id in groups and s.last_success_at is not None
    }


def rebaselined_outputs(
    specs: Sequence[OutputSpec], blocklists: Sequence[Source], groups: Mapping[str, str]
) -> set[str]:
    """Outputs whose shrink check this Compile skips.

    Since the last publish the Output lost a Source that fed it or added to its scores, or
    Sources that counted separately now count as one. The operator or a Catalog update did
    that, so a smaller Output is the intended new baseline, not an upstream failure. An
    Output published before ThreatCull recorded groups is included too, because its old
    scores may have counted those Sources separately.
    """
    return {spec.name for spec in specs if _is_rebaselined(spec, blocklists, groups)}


def _is_rebaselined(
    spec: OutputSpec, blocklists: Sequence[Source], groups: Mapping[str, str]
) -> bool:
    if spec.last_sources is not None and spec.last_sources - feeding_sources(spec, blocklists):
        return True
    if spec.last_groups is None:
        return spec.last_count is not None
    now = scoring_groups(spec, blocklists, groups)
    return bool(spec.last_groups.keys() - now.keys()) or _newly_joined(spec.last_groups, now)


def _newly_joined(before: Mapping[str, str], after: Mapping[str, str]) -> bool:
    """Whether two Sources in one group ``after`` were in different groups ``before``.

    Compares membership, not label text: adding a Source can change a group's label.
    """
    old_label: dict[str, str] = {}
    return any(
        old_label.setdefault(label, before[source_id]) != before[source_id]
        for source_id, label in after.items()
        if source_id in before
    )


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
