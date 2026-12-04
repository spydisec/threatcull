# SPDX-License-Identifier: AGPL-3.0-only
"""``source_urls``: the web label and the published form of a feed URL."""

import pytest

from threatcull.source_urls import LOCAL_FILE, feed_label, public_url


@pytest.mark.parametrize(
    ("url", "label"),
    [
        ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "feodotracker.abuse.ch"),
        (
            "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
            "github.com/stamparm/ipsum",
        ),
        ("https://raw.githubusercontent.com/onlyowner", "raw.githubusercontent.com"),
        ("file:///data/imports/x.txt", "local file"),
    ],
)
def test_feed_label_names_the_publisher(url: str, label: str) -> None:
    assert feed_label(url) == label


def test_feed_label_survives_malformed_urls() -> None:
    assert feed_label("https://[broken/list.txt") == "https://[broken/list.txt"


@pytest.mark.parametrize(
    ("url", "published"),
    [
        (
            "https://user:secret@feeds.example:8443/list.txt?token=abc#x",
            "https://feeds.example:8443/list.txt",
        ),
        ("https://feeds.example/list.txt", "https://feeds.example/list.txt"),
        ("https://[2001:db8::1]/list.txt", "https://[2001:db8::1]/list.txt"),
        ("file:///data/imports/x.txt", "local file"),
        ("https://[broken/list.txt", "(feed URL hidden)"),
        ("data:text/plain,1.2.3.4", "(feed URL hidden)"),
    ],
)
def test_published_feed_urls_carry_no_secrets(url: str, published: str) -> None:
    assert public_url(url) == published


def test_both_forms_hide_local_paths() -> None:
    url = "file:///data/imports/x.txt"
    assert feed_label(url) == public_url(url) == LOCAL_FILE
