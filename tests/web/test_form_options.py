# SPDX-License-Identifier: AGPL-3.0-only
"""Form options come from the Literal types, in the order those types list them."""

from __future__ import annotations

import re
from typing import Literal, get_args

import pytest
from fastapi.testclient import TestClient

from threatcull.catalog import Category
from threatcull.indicators import SourceKind
from threatcull.outputs.formats import OutputFormat
from threatcull.parsers import SourceFormat
from threatcull.tiers import Tier
from threatcull.web.dashboard import CATEGORY_LABELS
from threatcull.web.templating import literal_options

Colour = Literal["red", "green", "blue"]


def test_literal_options_keep_the_type_order_and_default_labels() -> None:
    assert literal_options(Colour, {"green": "Green"}) == (
        ("red", "red"),
        ("green", "Green"),
        ("blue", "blue"),
    )


def test_literal_options_refuse_a_label_for_an_unknown_value() -> None:
    with pytest.raises(ValueError, match="purple"):
        literal_options(Colour, {"purple": "Purple"})


def test_category_labels_cover_every_category() -> None:
    assert tuple(CATEGORY_LABELS) == get_args(Category)


def _select(html: str, name: str) -> list[str]:
    block = re.search(rf'<select name="{name}">(.*?)</select>', html, re.S)
    assert block is not None, name
    return re.findall(r'<option value="([^"]+)"', block.group(1))


@pytest.mark.usefixtures("logged_in")
def test_outputs_form_lists_every_kind_format_tier_and_category(client: TestClient) -> None:
    html = client.get("/outputs?create=1").text
    assert _select(html, "kind") == list(get_args(SourceKind))
    assert _select(html, "format") == list(get_args(OutputFormat))
    assert _select(html, "min_tier") == list(get_args(Tier))
    assert re.findall(r'name="categories" value="([^"]+)"', html) == list(get_args(Category))


@pytest.mark.usefixtures("logged_in")
def test_custom_source_form_lists_every_role_kind_category_and_format(
    client: TestClient,
) -> None:
    html = client.get("/sources?add=1").text
    assert _select(html, "role") == ["blocklist", "allowlist"]
    assert _select(html, "kind") == list(get_args(SourceKind))
    assert _select(html, "category") == list(get_args(Category))
    assert _select(html, "format") == list(get_args(SourceFormat))
    assert '<option value="plain">plain (one value per line)</option>' in html
