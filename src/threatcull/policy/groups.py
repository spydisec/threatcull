# SPDX-License-Identifier: AGPL-3.0-only
"""Groups: blocklist Sources that count once together in the Confidence Score.

Sources of one kind are in one group when they share a Source Family or the operator
answered that the two count as one list, directly or through another Source.
"""

from __future__ import annotations

from collections.abc import Iterable

from threatcull.store.sources import Source


def source_groups(sources: Iterable[Source], joined: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Map each blocklist Source id to its group's label, the smallest id in the group.

    Disabled Sources are included, so a chain through one holds while it is off. IP and
    domain Sources never share a group. A pair in ``joined`` that names an unknown Source,
    an allowlist Source or two kinds is ignored.
    """
    blocklists = {s.id: s for s in sources if s.role == "blocklist"}
    parent = {source_id: source_id for source_id in blocklists}

    def root(source_id: str) -> str:
        while parent[source_id] != source_id:
            parent[source_id] = parent[parent[source_id]]
            source_id = parent[source_id]
        return source_id

    def join(a: str, b: str) -> None:
        # The smaller id stays the root, so a root is always its group's label.
        first, second = sorted((root(a), root(b)))
        parent[second] = first

    family_member: dict[tuple[str, str], str] = {}
    for source in blocklists.values():
        join(source.id, family_member.setdefault((source.kind, source.family), source.id))
    for a, b in joined:
        if a in blocklists and b in blocklists and blocklists[a].kind == blocklists[b].kind:
            join(a, b)
    return {source_id: root(source_id) for source_id in blocklists}
