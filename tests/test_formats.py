# SPDX-License-Identifier: AGPL-3.0-only
"""``outputs.formats``: one table describes every Output format."""

from pathlib import Path
from typing import get_args

import pytest

from threatcull.outputs.files import holds, output_path
from threatcull.outputs.formats import FORMATS, LINE_FORMATS, OutputFormat
from threatcull.store.outputs import OutputSpec


def test_every_format_has_an_entry() -> None:
    assert set(FORMATS) == set(get_args(OutputFormat))


def test_the_table_holds_the_published_facts() -> None:
    facts = {
        fmt: (spec.extension, spec.media_type, spec.comment_prefix, spec.domain_only)
        for fmt, spec in FORMATS.items()
    }
    text = "text/plain; charset=utf-8"
    assert facts == {
        "plain": ("txt", text, "#", False),
        "plain-no-comments": ("txt", text, None, False),
        "hosts": ("txt", text, "#", True),
        "adguard": ("txt", text, "!", True),
        "rpz": ("rpz", text, ";", True),
        "csv": ("csv", "text/csv; charset=utf-8", None, False),
        "json": ("json", "application/json", None, False),
    }
    assert frozenset({"plain", "plain-no-comments", "hosts", "adguard", "rpz"}) == LINE_FORMATS


@pytest.mark.parametrize("fmt", sorted(fmt for fmt, spec in FORMATS.items() if spec.domain_only))
def test_domain_only_formats_refuse_ip_outputs(fmt: OutputFormat) -> None:
    with pytest.raises(ValueError, match="only suits domain Outputs"):
        OutputSpec("ips", "ip", frozenset({"malicious"}), "low", None, fmt)


@pytest.mark.parametrize("fmt", sorted(FORMATS))
def test_output_path_uses_the_format_extension(fmt: OutputFormat) -> None:
    spec = OutputSpec("doms", "domain", frozenset({"malicious"}), "low", None, fmt)
    assert output_path(Path("/out"), spec) == Path(f"/out/doms.{FORMATS[fmt].extension}")


def test_a_file_without_comment_lines_holds_its_first_and_last_entry(tmp_path: Path) -> None:
    spec = OutputSpec("ips", "ip", frozenset({"malicious"}), "low", None, "plain-no-comments")
    path = output_path(tmp_path, spec)
    path.write_text("45.9.20.1\n45.9.20.20\n")
    assert holds(path, spec, "45.9.20.1")
    assert holds(path, spec, "45.9.20.20")
    assert not holds(path, spec, "45.9.20.2")
    assert not holds(path, spec, "5.9.20.1")
