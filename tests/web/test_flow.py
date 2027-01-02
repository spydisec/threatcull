# SPDX-License-Identifier: AGPL-3.0-only
"""The dashboard's flow picture: its numbers add up and its ribbons join."""

from __future__ import annotations

from dataclasses import replace

import pytest

from threatcull.store.runs import CompileStats, SourceShare
from threatcull.web.flow import flow

KINDS = {"ads": "domain", "ips": "ip", "more-ips": "ip"}
STATS = CompileStats(
    listed=1000,
    unique=700,
    rejected=60,
    allowlisted=40,
    home=10,
    ranges=5,
    tiers={"high": 50, "medium": 150, "low": 420},
    sources={
        "ads": SourceShare(800, 1),
        "ips": SourceShare(150, 1),
        "more-ips": SourceShare(50, 1),
    },
    kinds={"ip": {"high": 50, "medium": 50}, "domain": {"medium": 100, "low": 420}},
)


def test_what_came_in_equals_what_was_kept_plus_what_was_removed() -> None:
    picture = flow(STATS, KINDS)
    assert picture is not None
    assert picture.total == 1000
    assert picture.invalid == 60  # counted apart: a total, never split by kind
    assert [(n.value, n.label) for n in picture.inputs] == [
        (800, "from 1 domain list"),
        (200, "from 2 IP lists"),
    ]
    assert [(n.value, n.name) for n in picture.results] == [
        (520, "domains to block"),
        (100, "IPs to block"),
        (380, "removed"),
    ]
    assert sum(n.value for n in picture.inputs) == picture.total
    assert sum(n.value for n in picture.results) == picture.total


def test_every_reason_for_removal_is_named_and_adds_up() -> None:
    picture = flow(STATS, KINDS)
    assert picture is not None
    assert picture.results[-1].detail == (
        "300 duplicates, 40 allowlisted, 10 in My network, 5 ranges left out, 25 without a Tier"
    )
    assert picture.results[-1].value == 300 + 40 + 10 + 5 + 25


def test_only_the_kinds_in_use_are_drawn() -> None:
    stats = CompileStats(
        listed=10,
        unique=10,
        rejected=0,
        allowlisted=0,
        home=0,
        tiers={"low": 10},
        sources={"ips": SourceShare(10, 10)},
        kinds={"ip": {"low": 10}, "domain": {"low": 0}},
    )
    picture = flow(stats, KINDS)
    assert picture is not None
    assert [n.tone for n in picture.inputs] == ["ip"]
    assert [n.tone for n in picture.results] == ["ip"]


@pytest.mark.parametrize(
    ("stats", "kinds", "label"),
    [
        (STATS, {"ads": "domain", "ips": "ip"}, "from 3 lists"),  # one was deleted since
        (replace(STATS, sources={}), KINDS, "from your lists"),  # a Run from an old version
    ],
)
def test_lists_of_unknown_kind_are_drawn_as_one_input(
    stats: CompileStats, kinds: dict[str, str], label: str
) -> None:
    picture = flow(stats, kinds)
    assert picture is not None
    assert [(n.value, n.label, n.tone) for n in picture.inputs] == [(1000, label, "all")]


def test_runs_from_before_the_kinds_were_counted_show_one_total() -> None:
    picture = flow(replace(STATS, kinds={}), KINDS)
    assert picture is not None
    assert [(n.value, n.name) for n in picture.results] == [
        (620, "entries to block"),
        (380, "removed"),
    ]


def test_ribbons_fill_the_middle_bar_and_small_flows_stay_visible() -> None:
    tiny = replace(
        STATS,
        listed=1_000_001,
        unique=1_000_001,
        allowlisted=0,
        home=0,
        ranges=0,
        tiers={"low": 1_000_001},
        sources={"ads": SourceShare(1_000_000, 1), "ips": SourceShare(1, 1)},
        kinds={"domain": {"low": 1_000_000}, "ip": {"low": 1}},
    )
    picture = flow(tiny, KINDS)
    assert picture is not None
    assert min(n.height for n in picture.inputs) >= 10
    assert sum(n.height for n in picture.results) == pytest.approx(picture.mid_height)
    last = picture.results[-1]
    assert last.y + last.height < picture.height


def test_nothing_listed_draws_no_picture() -> None:
    assert flow(CompileStats(0, 0, 0, 0, 0), {}) is None


def test_bars_are_to_scale_and_the_smallest_stay_visible() -> None:
    picture = flow(
        replace(
            STATS,
            sources={**STATS.sources, "ips": SourceShare(199, 1), "more-ips": SourceShare(1, 1)},
        ),
        KINDS,
    )
    assert picture is not None
    assert [n.percent for n in picture.inputs] == pytest.approx([80, 20])
    assert picture.results[-1].percent == pytest.approx(100 * picture.results[-1].value / 1000)
    small = flow(
        replace(STATS, sources={"ads": SourceShare(999, 1), "ips": SourceShare(1, 1)}), KINDS
    )
    assert small is not None
    assert small.inputs[-1].percent == 2


def test_a_source_that_changed_kind_keeps_the_kind_it_had_in_that_compile() -> None:
    picture = flow(replace(STATS, source_kinds=KINDS), {**KINDS, "ads": "ip"})
    assert picture is not None
    assert [n.label for n in picture.inputs] == ["from 1 domain list", "from 2 IP lists"]
