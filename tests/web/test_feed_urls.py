# SPDX-License-Identifier: AGPL-3.0-only
"""``web.feed_urls.feed_url``: one builder for both feed URL styles."""

import pytest

from threatcull.web.feed_urls import feed_url


@pytest.mark.parametrize(
    ("args", "url"),
    [
        (("", "ip-high"), "/o/ip-high"),
        (("http://testserver/", "ip-high", "tok"), "http://testserver/o/ip-high?token=tok"),
        (("http://testserver/", "ip-high", "tok", "path"), "http://testserver/o/ip-high/tok"),
        (("https://host/prefix/", "d", "tok"), "https://host/prefix/o/d?token=tok"),
        (("https://host", "d", "<feed-token>"), "https://host/o/d?token=<feed-token>"),
    ],
)
def test_feed_url_shapes(args: tuple[str, ...], url: str) -> None:
    assert feed_url(*args) == url  # type: ignore[arg-type]
