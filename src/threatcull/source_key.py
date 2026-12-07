# SPDX-License-Identifier: AGPL-3.0-only
"""A custom Source's key: a secret sent as a request header or a query parameter (#116).

This module holds the rules every path (web form, CLI, Fetch) shares: which header and
parameter names are allowed, what a secret may contain, how a request carries the key,
and how text that might contain the key is cleaned before anyone sees it. The store
keeps keys in ``store.source_keys``; nothing here touches the database.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal, get_args
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlsplit

import httpx

SendAs = Literal["header", "query"]
Origin = tuple[str, str, int | None]
SEND_AS_VALUES: tuple[SendAs, ...] = get_args(SendAs)
# What the key's place in text, errors and logs is replaced with.
HIDDEN = "[key hidden]"
MAX_NAME = 100
MAX_SECRET = 4096
# A shorter key is refused: the Fetch hides the key wherever it appears in URLs and
# messages, and a short one ("feed") would match ordinary text there.
MIN_SECRET = 8
# A secret this long or longer shows its last 4 characters on the Sources page; a
# shorter one shows nothing, since 4 characters would give away too much of it.
HINT_MIN_LENGTH = 16

# RFC 9110 section 5.6.2: a header name is a "token".
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# Headers a key must not replace: the ones that frame the request, the cookie jar, and
# the ones ThreatCull sets itself (the conditional-request validators, the User-Agent).
REFUSED_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "cookie",
        "if-none-match",
        "if-modified-since",
        "user-agent",
    }
)
_QUERY_NAME = re.compile(r"[A-Za-z0-9._~-]+")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True, slots=True)
class SourceKey:
    """How a Source's key is sent and the key itself.

    ``secret`` stays out of ``repr``, so a key that ends up in a log line or a test
    failure shows its place and name only.
    """

    send_as: SendAs
    name: str
    secret: str = field(repr=False)

    @property
    def hint(self) -> str:
        """The last 4 characters of a long secret, for the Sources page; empty otherwise."""
        return self.secret[-4:] if len(self.secret) >= HINT_MIN_LENGTH else ""


def make_key(send_as: str, name: str, secret: str) -> SourceKey:
    """Check a key as an operator entered it; raises ``ValueError`` with a message for them.

    Surrounding whitespace in the name and the secret is dropped: HTTP strips it from a
    header value anyway, and a pasted key often carries a newline.
    """
    if send_as not in SEND_AS_VALUES:
        raise ValueError("a key is sent as a header or as a query parameter")
    name, secret = name.strip(), secret.strip()
    if not name:
        raise ValueError(f"name the {_place(send_as)} that carries the key")
    if len(name) > MAX_NAME:
        raise ValueError(f"the {_place(send_as)} name is longer than {MAX_NAME} characters")
    if send_as == "header":
        if not _TOKEN.fullmatch(name):
            raise ValueError(
                f"{name!r} is not a valid header name: use letters, digits and - (e.g. Auth-Key)"
            )
        if name.lower() in REFUSED_HEADERS:
            raise ValueError(f"ThreatCull does not send a key in the {name} header")
    elif not _QUERY_NAME.fullmatch(name):
        raise ValueError(
            f"{name!r} is not a valid query parameter name: use letters, digits, . _ ~ and -"
        )
    if not secret:
        raise ValueError("enter the key")
    if len(secret) > MAX_SECRET:
        raise ValueError(f"the key is longer than {MAX_SECRET} characters")
    if _CONTROL.search(secret):
        raise ValueError("the key cannot contain line breaks or other control characters")
    if send_as == "header" and not secret.isascii():
        raise ValueError("a key sent in a header must be plain ASCII text")
    if len(secret) < MIN_SECRET:
        raise ValueError(f"the key is shorter than {MIN_SECRET} characters")
    return SourceKey(send_as, name, secret)


def _place(send_as: str) -> str:
    return "header" if send_as == "header" else "query parameter"


PLAIN_HTTP_WARNING = (
    "the Source uses http://, so the key travels unencrypted; "
    "use an https:// URL if the publisher offers one"
)


def sent_unencrypted(url: str) -> bool:
    """Whether a key for ``url`` would cross the network in clear text (plain http)."""
    return url.lower().startswith("http://")


def url_names_parameter(url: str, name: str) -> bool:
    """Whether ``url``'s query string already has a parameter called ``name``."""
    try:
        query = urlsplit(url).query
    except ValueError:
        return False
    return any(key == name for key, _ in parse_qsl(query, keep_blank_values=True))


def check_url(url: str, key: SourceKey) -> None:
    """Refuse a Source URL that already carries the parameter a query key goes in.

    ThreatCull adds the key to the URL at request time and stores the URL without it,
    so the URL shown, exported and logged never holds the key.
    """
    if key.send_as == "query" and url_names_parameter(url, key.name):
        raise ValueError(
            f"remove the {key.name} parameter from the URL: ThreatCull adds the key itself"
        )


def origin(url: httpx.URL) -> Origin:
    """Scheme, host and port: a key goes only to the origin of its Source's URL."""
    port = url.port
    if port is None:
        port = {"http": 80, "https": 443}.get(url.scheme)
    return (url.scheme, url.host, port)


class KeyLeakError(ValueError):
    """A request to another origin would still carry the key."""


def apply_to(request: httpx.Request, key: SourceKey, source_origin: Origin) -> bool:
    """Put ``key`` on ``request`` if it goes to the Source's origin; take it off if not.

    Returns whether the request carries the key. The first request always goes to
    the Source's own URL. A redirect elsewhere drops the key header and the key's
    query parameter. A redirect that names another origin and still carries the key
    anywhere in its URL (user info, path or query) raises ``KeyLeakError``: the
    Fetch stops instead of sending the key there.
    """
    if origin(request.url) == source_origin:
        if key.send_as == "header":
            request.headers[key.name] = key.secret
        else:
            request.url = request.url.copy_set_param(key.name, key.secret)
        return True
    if key.send_as == "header":
        request.headers.pop(key.name, None)
    raw_query = request.url.query.decode("ascii", errors="replace")
    if any(
        unquote_plus(name) == key.name and _holds(value, key)
        for name, _, value in (pair.partition("=") for pair in raw_query.split("&"))
    ):
        request.url = request.url.copy_remove_param(key.name)
    if _carries(request.url, key):
        raise KeyLeakError(
            "a redirect to another site carries the key; ThreatCull did not follow it"
        )
    return False


def _carries(url: httpx.URL, key: SourceKey) -> bool:
    """Whether ``url`` holds the key anywhere, however it is spelled."""
    return _holds(str(url), key)


def _holds(raw: str, key: SourceKey) -> bool:
    """Whether URL text holds the key, as is or percent-decoded either way."""
    return any(redact(text, key) != text for text in (raw, unquote(raw), unquote_plus(raw)))


def same_origin(old_url: str, new_url: str) -> bool:
    """Whether two Source URLs share scheme, host and port. A URL that does not parse,
    or a ``file://`` URL, shares an origin with nothing."""
    try:
        old, new = httpx.URL(old_url), httpx.URL(new_url)
    except httpx.InvalidURL:
        return False
    if "file" in (old.scheme, new.scheme):
        return False
    return origin(old) == origin(new)


def redact(text: str, key: SourceKey | None) -> str:
    """``text`` with the key replaced by ``HIDDEN``, in every form a URL may spell it."""
    if key is None:
        return text
    for form in sorted(
        {key.secret, quote(key.secret, safe=""), quote_plus(key.secret)}, key=len, reverse=True
    ):
        text = text.replace(form, HIDDEN)
    return text
