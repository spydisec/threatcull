# SPDX-License-Identifier: AGPL-3.0-only
import csv
import io
import json
from dataclasses import replace

import pytest

from tests.factories import render
from threatcull.outputs.formats import LINE_FORMATS, OutputFormat
from threatcull.outputs.render import (
    Attribution,
    RenderContext,
    entry,
    line,
)
from threatcull.policy.scoring import ScoredIndicator

ITEMS = [
    ScoredIndicator(
        "evil.example.com",
        "domain",
        3,
        "high",
        ("src-a", "src-b", "src-c"),
        frozenset({"malicious"}),
        "2026-09-20T00:00:00+00:00",
        "2026-09-24T11:00:00+00:00",
    ),
    ScoredIndicator(
        "bad.example.net",
        "domain",
        1,
        "low",
        ("src-a",),
        frozenset({"phishing"}),
        "2026-09-23T00:00:00+00:00",
        "2026-09-24T10:00:00+00:00",
    ),
]
CTX = RenderContext(
    output_name="demo",
    generated_at="2026-09-24T12:00:00+00:00",
    attributions=(
        Attribution("Source A", "https://a.example/list.txt"),
        Attribution("Source B", "local file"),
    ),
    source_names={"src-a": "Source A", "src-b": "Source B", "src-c": "Source C"},
)


def _header(prefix: str) -> str:
    return (
        f"{prefix} ThreatCull output: demo\n"
        f"{prefix} Generated: 2026-09-24T12:00:00+00:00\n"
        f"{prefix} Entries: 2\n"
        f"{prefix} Sources:\n"
        f"{prefix}   - Source A | https://a.example/list.txt\n"
        f"{prefix}   - Source B | local file\n"
    )


def test_plain() -> None:
    assert render("plain", ITEMS, CTX) == _header("#") + "evil.example.com\nbad.example.net\n"


def test_hosts() -> None:
    expected = _header("#") + "0.0.0.0 evil.example.com\n0.0.0.0 bad.example.net\n"
    assert render("hosts", ITEMS, CTX) == expected


def test_adguard() -> None:
    expected = _header("!") + "||evil.example.com^\n||bad.example.net^\n"
    assert render("adguard", ITEMS, CTX) == expected


def test_rpz() -> None:
    expected = _header(";") + (
        "$TTL 300\n"
        "@ IN SOA localhost. hostmaster.localhost. 1790251200 3600 600 86400 300\n"
        "@ IN NS localhost.\n"
        "evil.example.com CNAME .\n"
        "*.evil.example.com CNAME .\n"
        "bad.example.net CNAME .\n"
        "*.bad.example.net CNAME .\n"
    )
    assert render("rpz", ITEMS, CTX) == expected


def test_csv() -> None:
    rows = list(csv.reader(io.StringIO(render("csv", ITEMS, CTX))))
    assert rows[0] == ["indicator", "kind", "score", "tier", "sources", "first_seen", "last_seen"]
    assert rows[1] == [
        "evil.example.com",
        "domain",
        "3",
        "high",
        "Source A;Source B;Source C",
        "2026-09-20T00:00:00+00:00",
        "2026-09-24T11:00:00+00:00",
    ]
    assert len(rows) == 3


def test_json() -> None:
    doc = json.loads(render("json", ITEMS, CTX))
    assert (doc["output"], doc["generated_at"], doc["count"]) == ("demo", CTX.generated_at, 2)
    assert doc["attribution"][0] == {"name": "Source A", "url": "https://a.example/list.txt"}
    assert doc["indicators"][1] == {
        "indicator": "bad.example.net",
        "kind": "domain",
        "score": 1,
        "tier": "low",
        "sources": ["Source A"],
        "first_seen": "2026-09-23T00:00:00+00:00",
        "last_seen": "2026-09-24T10:00:00+00:00",
    }


def test_empty_plain_output_is_just_the_header() -> None:
    assert render("plain", [], CTX).splitlines()[2] == "# Entries: 0"


@pytest.mark.parametrize("items", [ITEMS, ITEMS[:1], []])
def test_json_is_byte_identical_to_one_json_dumps(items: list[ScoredIndicator]) -> None:
    doc = json.loads(render("json", items, CTX))
    assert render("json", items, CTX) == json.dumps(doc, indent=2) + "\n"


def test_csv_quotes_like_the_csv_module() -> None:
    odd = replace(ITEMS[1], source_ids=("src-x",))
    ctx = replace(CTX, source_names={"src-x": 'Quoted, "odd" name'})
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerow(
        [
            odd.value,
            odd.kind,
            odd.score,
            odd.tier,
            'Quoted, "odd" name',
            odd.first_seen,
            odd.last_seen,
        ]
    )
    assert render("csv", [odd], ctx).splitlines(keepends=True)[1] == buffer.getvalue()


def test_csv_keeps_an_entry_on_one_line_when_a_source_name_has_a_line_break() -> None:
    odd = replace(ITEMS[1], source_ids=("src-x",))
    ctx = replace(CTX, source_names={"src-x": "First\n45.9.20.1,ip"})
    lines = render("csv", [odd], ctx).splitlines()
    assert len(lines) == 2
    assert '"First 45.9.20.1,ip"' in lines[1]


@pytest.mark.parametrize("fmt", ["plain", "hosts", "adguard", "rpz"])
def test_a_value_with_a_line_break_is_never_written(fmt: OutputFormat) -> None:
    item = ITEMS[0].__class__(
        **{**{f: getattr(ITEMS[0], f) for f in ITEMS[0].__slots__}, "value": "a\n.com"}
    )
    with pytest.raises(ValueError, match="line break"):
        entry(fmt, item, CTX, 0)


@pytest.mark.parametrize("fmt", sorted(LINE_FORMATS))
def test_line_writes_what_entry_writes(fmt: OutputFormat) -> None:
    # Compile writes these formats from the value alone; the text must not differ.
    item = ScoredIndicator(
        "evil.test", "domain", 2, "medium", ("a", "b"), frozenset({"malicious"}), "x", "y"
    )
    ctx = RenderContext("out", "2026-01-01T00:00:00+00:00", (), {})

    assert line(fmt, item.value) == entry(fmt, item, ctx, 0)


@pytest.mark.parametrize("fmt", sorted(LINE_FORMATS))
def test_line_refuses_a_value_with_a_line_break(fmt: OutputFormat) -> None:
    with pytest.raises(ValueError, match="line break"):
        line(fmt, "evil.test\nother.test")


def test_csv_and_json_are_not_line_formats() -> None:
    assert frozenset({"plain", "plain-no-comments", "hosts", "adguard", "rpz"}) == LINE_FORMATS
