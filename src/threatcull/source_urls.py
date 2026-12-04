# SPDX-License-Identifier: AGPL-3.0-only
"""How a Source's feed URL is shown: a short label on the web pages, a cleaned URL in Outputs.

Both forms show a ``file://`` Source as ``LOCAL_FILE``, so neither ever reveals a path on
the ThreatCull host.
"""

from __future__ import annotations

from urllib.parse import urlparse, urlsplit, urlunsplit

LOCAL_FILE = "local file"
_HIDDEN = "(feed URL hidden)"


def _is_local(url: str) -> bool:
    return url.startswith("file://")


def feed_label(url: str) -> str:
    """Who publishes a feed, for the web pages: its host, ``github.com/owner/repo`` for a
    raw GitHub file, or ``LOCAL_FILE`` for a file:// Source. A URL that does not parse
    shows as itself."""
    if _is_local(url):
        return LOCAL_FILE
    try:
        parts = urlparse(url)
    except ValueError:  # e.g. an unmatched "[": show the URL rather than fail the page
        return url
    segments = [segment for segment in parts.path.split("/") if segment]
    if parts.hostname == "raw.githubusercontent.com" and len(segments) >= 2:  # noqa: PLR2004
        return f"github.com/{segments[0]}/{segments[1]}"
    return parts.hostname or url


def public_url(url: str) -> str:
    """A feed URL safe to publish in an Output header: ``LOCAL_FILE`` for a file:// Source,
    and never credentials, a query string or a fragment (they often carry API keys). A URL
    that does not parse, or has no host, shows as ``(feed URL hidden)``."""
    if _is_local(url):
        return LOCAL_FILE
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return _HIDDEN
    if not host:
        return _HIDDEN
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
