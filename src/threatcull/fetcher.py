# SPDX-License-Identifier: AGPL-3.0-only
"""Fetcher: retrieve a Source over HTTP(S) or from a local file (the air-gap seam)."""

from __future__ import annotations

import codecs
import contextlib
import contextvars
import hashlib
import io
import logging
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Literal, Protocol, TextIO
from urllib.parse import unquote, urlparse

import httpx

from threatcull import __version__, netguard
from threatcull.source_key import KeyLeakError, SourceKey, apply_to, origin, redact

USER_AGENT = f"ThreatCull/{__version__} (+https://github.com/spydisec/threatcull)"
DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_BYTES = 128 * 1024 * 1024
RETRY_DELAYS = (1.0, 2.0, 4.0)
_FILE_CHUNK = 1024 * 1024
# A spooled download stays in memory up to this size, then moves to a temporary
# file (in TMPDIR: /data in the image), so a 100 MB list never sits in RAM.
SPOOL_IN_MEMORY = 8 * 1024 * 1024
_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
# FetchResult.head skips these before the first character it returns.
_LEADING_SPACE = " \t\r\n\x0b\x0c\ufeff"
# The statuses that mean a keyed Source refused its key.
_KEY_REFUSED = frozenset({401, 403})


# Set while a keyed download runs, so the httpx log filter knows to hide the URL's path.
_KEYED_DOWNLOAD: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "threatcull_keyed_download", default=False
)


def _loggable(url: httpx.URL) -> httpx.URL:
    """``url`` without its query and fragment; only its origin during a keyed download.

    A redirect on the Source's own origin may carry the key in its path, so a keyed
    download logs the scheme, host and port alone.
    """
    if _KEYED_DOWNLOAD.get():
        return httpx.URL(scheme=url.scheme, host=url.host, port=url.port, path="/")
    return url.copy_with(query=None, fragment=None)


class _NoQueryInLogs(logging.Filter):
    """httpx logs every request URL at INFO level: hide the parts where a key may sit."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                _loggable(arg) if isinstance(arg, httpx.URL) else arg for arg in record.args
            )
        return True


_HTTPX_LOG = logging.getLogger("httpx")
if not any(isinstance(existing, _NoQueryInLogs) for existing in _HTTPX_LOG.filters):
    _HTTPX_LOG.addFilter(_NoQueryInLogs())


class FetchError(Exception):
    """A Source could not be retrieved."""


class _RetryableError(Exception):
    pass


class _BorrowedText(io.TextIOWrapper):
    """A text stream over a file it does not own: closing it leaves the file open."""

    def close(self) -> None:
        with contextlib.suppress(ValueError):  # already detached
            self.detach()


@dataclass(frozen=True, slots=True)
class _Spool:
    """A download copied to a spooled temporary file, with the SHA-256 of its bytes."""

    file: IO[bytes]
    sha256: str


@dataclass(frozen=True, slots=True)
class FetchResult:
    """A download: its status, HTTP validators, content type and content.

    The content sits either in memory, as decoded text, or in a spooled
    temporary file (see :meth:`spooled`). Read it through :meth:`text_stream`,
    :meth:`head`, :meth:`read_text` and :attr:`sha256`, which work the same for
    both. Whoever receives a result calls :meth:`close` when done; it frees the
    temporary file, if there is one.
    """

    status: Literal["ok", "not_modified"]
    _text: str = ""
    etag: str | None = None
    last_modified: str | None = None
    content_type: str | None = None
    _spool: _Spool | None = field(default=None, repr=False)

    @classmethod
    def spooled(
        cls,
        file: IO[bytes],
        sha256: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        content_type: str | None = None,
    ) -> FetchResult:
        """A download held in ``file`` (binary, positioned at the start).

        ``sha256`` is the hex digest of the file's bytes. The result owns the
        file from now on: :meth:`close` closes it.
        """
        return cls("ok", "", etag, last_modified, content_type, _Spool(file, sha256))

    @property
    def sha256(self) -> str:
        """Hex SHA-256 of the content.

        A spooled download brings the digest computed while downloading; an
        in-memory one hashes its text (UTF-8) on each call.
        """
        if self._spool is not None:
            return self._spool.sha256
        return hashlib.sha256(self._text.encode("utf-8", "surrogatepass")).hexdigest()

    def text_stream(self) -> TextIO:
        """The content as a text stream from the start, decoded as UTF-8.

        Undecodable bytes become U+FFFD and line endings stay as they are
        (``newline=""``). A spooled file is read as the stream is consumed, so
        a large download never sits in memory whole. Closing or dropping the
        stream leaves the file open; :meth:`close` closes it.
        """
        if self._spool is None:
            return io.StringIO(self._text, newline="")
        self._spool.file.seek(0)
        return _BorrowedText(self._spool.file, encoding="utf-8", errors="replace", newline="")

    def head(self, limit: int) -> str:
        """The content from its first non-whitespace character on, at most ``limit`` characters.

        However much whitespace comes first, the result starts at the first
        character after it. A spooled file is read in chunks of ``limit``
        bytes and rewound afterwards, so the head may come out shorter than
        ``limit``.
        """
        if self._spool is None:
            return self._text.lstrip(_LEADING_SPACE)[:limit]
        file = self._spool.file
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        try:
            while chunk := file.read(limit):
                content = decoder.decode(chunk).lstrip(_LEADING_SPACE)
                if content:
                    return content
            return decoder.decode(b"", final=True).lstrip(_LEADING_SPACE)
        finally:
            file.seek(0)

    def read_text(self) -> str:
        """The whole content as one string.

        This reads a spooled download into memory: use it for small downloads
        (the Catalog, the public-IP lookup) and :meth:`text_stream` for Sources.
        """
        if self._spool is None:
            return self._text
        file = self._spool.file
        file.seek(0)
        try:
            return file.read().decode("utf-8", errors="replace")
        finally:
            file.seek(0)

    def close(self) -> None:
        """Free the temporary file of a spooled download; nothing to do otherwise."""
        if self._spool is not None:
            self._spool.file.close()


def make_client(
    *,
    timeout: float = DEFAULT_TIMEOUT,
    follow_redirects: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    """The httpx.Client for ThreatCull's downloads: it sends the ThreatCull User-Agent.

    By default it follows redirects and waits ``DEFAULT_TIMEOUT`` seconds. It refuses
    private addresses (see ``netguard``) unless it gets a ``transport`` of its own. The
    caller closes it.
    """
    client = httpx.Client(
        timeout=timeout,
        follow_redirects=follow_redirects,
        headers={"User-Agent": USER_AGENT},
        transport=transport,
        limits=netguard.LIMITS,
    )
    if transport is None:
        netguard.guard(client)
    return client


class Fetcher(Protocol):
    """Downloads one URL; the seam that tests and the air-gapped ``file://`` case use.

    ``etag`` and ``last_modified`` are the validators of the last download; a
    fetcher that gets them may answer with a ``not_modified`` FetchResult, which
    carries no content. ``key`` is the Source's key, if it has one: it goes with
    the request, never into an error message. Anything that stops the download
    (network, HTTP status, size limit) raises FetchError. The caller owns the
    returned FetchResult and must close it.
    """

    def __call__(
        self,
        url: str,
        *,
        etag: str | None,
        last_modified: str | None,
        key: SourceKey | None = None,
    ) -> FetchResult: ...


class HttpFetcher:
    """The Fetcher for real downloads: HTTP(S) through httpx, and ``file://`` from disk.

    It sends the validators as If-None-Match and If-Modified-Since, retries
    transport errors and HTTP 429, 500, 502, 503 and 504 after each of
    ``retry_delays``, and raises FetchError for any other status but 200 and 304,
    or once the body passes ``max_bytes``. ``spool=True`` keeps the body in a
    spooled temporary file instead of one string (see :func:`spooling_fetcher`).

    With a ``key`` it follows redirects itself, so the key goes only to the
    origin (scheme, host and port) of ``url``: a redirect to another origin
    gets the request without it. A 401 or 403 then says the key was refused,
    and no error message holds the key.
    """

    def __init__(
        self,
        client: httpx.Client | None = None,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        retry_delays: tuple[float, ...] = RETRY_DELAYS,
        sleep: Callable[[float], None] = time.sleep,
        spool: bool = False,
    ) -> None:
        self._client = client or make_client()
        self._max_bytes = max_bytes
        self._retry_delays = retry_delays
        self._sleep = sleep
        # spool=True (Source Fetches): return the body as a spooled file plus its
        # SHA-256 instead of one decoded string. Small fetches (the Catalog,
        # the public-IP lookup) keep spool=False and read ``text``.
        self._spool = spool

    def __call__(
        self,
        url: str,
        *,
        etag: str | None,
        last_modified: str | None,
        key: SourceKey | None = None,
    ) -> FetchResult:
        if url.startswith("file://"):
            return _read_file(url, self._max_bytes, spool=self._spool)
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        if key is None:
            return self._retrying(url, headers, None)
        try:
            return self._retrying(url, headers, key)
        except FetchError as exc:
            # No chained cause: an httpx exception could name the request URL.
            raise FetchError(redact(str(exc), key)) from None

    def _retrying(self, url: str, headers: dict[str, str], key: SourceKey | None) -> FetchResult:
        for delay in self._retry_delays:
            try:
                return self._get(url, headers, key)
            except _RetryableError:
                self._sleep(delay)
        try:
            return self._get(url, headers, key)
        except _RetryableError as exc:
            raise FetchError(str(exc)) from exc

    def _get(self, url: str, headers: dict[str, str], key: SourceKey | None) -> FetchResult:
        try:
            with netguard.download():
                if key is not None:
                    return self._get_keyed(url, headers, key)
                with self._client.stream("GET", url, headers=headers) as response:
                    return self._read(url, response)
        except netguard.RefusedAddressError as exc:
            raise FetchError(f"Refused {url}: {exc}") from exc
        except httpx.TransportError as exc:
            raise _RetryableError(f"{type(exc).__name__} fetching {url}: {exc}") from exc
        except httpx.RequestError as exc:
            # Non-transport request errors (e.g. DecodingError, TooManyRedirects) are
            # not transient, so fail immediately instead of retrying.
            raise FetchError(f"{type(exc).__name__} fetching {url}: {exc}") from exc
        except (httpx.InvalidURL, httpx.StreamError, httpx.CookieConflict) as exc:
            # Not RequestErrors: a bad redirect Location raises InvalidURL inside send().
            # Callers only expect FetchError.
            raise FetchError(f"{type(exc).__name__} fetching {url}: {exc}") from exc

    def _get_keyed(self, url: str, headers: dict[str, str], key: SourceKey) -> FetchResult:
        """Download ``url`` with ``key``, following redirects one hop at a time.

        httpx would carry a custom header such as ``Auth-Key`` to any host a
        redirect names; here each hop gets the key only when it goes to the
        origin of ``url``.
        """
        token = _KEYED_DOWNLOAD.set(True)
        try:
            return self._follow_keyed(url, headers, key)
        finally:
            _KEYED_DOWNLOAD.reset(token)
            # A cookie a keyed download received may hold the key or a session made
            # with it: no later request, to this Source or another, sends it.
            self._client.cookies.clear()

    def _follow_keyed(self, url: str, headers: dict[str, str], key: SourceKey) -> FetchResult:
        request = self._client.build_request("GET", url, headers=headers)
        source_origin = origin(request.url)
        for _hop in range(self._client.max_redirects + 1):
            try:
                sent = apply_to(request, key, source_origin)
            except KeyLeakError as exc:
                raise FetchError(f"{exc} (from {url})") from None
            # No hop sends a cookie: one set by the Source could reach another origin,
            # or the same host over plain http, on a redirect.
            request.headers.pop("Cookie", None)
            response = self._client.send(request, stream=True, follow_redirects=False)
            try:
                if response.next_request is None:
                    # A 401 or 403 blames the key only when this request carried it.
                    return self._read(url, response, keyed=sent)
                request = response.next_request
            finally:
                response.close()
        raise FetchError(f"too many redirects fetching {url}")

    def _read(self, url: str, response: httpx.Response, *, keyed: bool = False) -> FetchResult:
        etag = response.headers.get("ETag")
        last_modified = response.headers.get("Last-Modified")
        if response.status_code == httpx.codes.NOT_MODIFIED:
            return FetchResult("not_modified", etag=etag, last_modified=last_modified)
        if response.status_code in _RETRY_STATUSES:
            raise _RetryableError(f"HTTP {response.status_code} from {url}")
        if keyed and response.status_code in _KEY_REFUSED:
            raise FetchError(
                f"HTTP {response.status_code} from {url}: the Source refused its key "
                "(check the key, or replace it on the Sources page)"
            )
        if response.status_code != httpx.codes.OK:
            raise FetchError(f"HTTP {response.status_code} from {url}")
        content_type = response.headers.get("Content-Type")
        if self._spool:
            body, digest = _spool_to_file(response.iter_bytes(), self._max_bytes, url)
            return FetchResult.spooled(
                body, digest, etag=etag, last_modified=last_modified, content_type=content_type
            )
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > self._max_bytes:
                raise FetchError(f"{url} exceeds {self._max_bytes} bytes")
        text = data.decode("utf-8", errors="replace")
        return FetchResult("ok", text, etag, last_modified, content_type)


def spooling_fetcher() -> Fetcher:
    """The Fetcher for Source Fetches: a large list goes to a temporary file, not RAM."""
    return HttpFetcher(spool=True)


def _spool_to_file(chunks: Iterable[bytes], max_bytes: int, label: object) -> tuple[IO[bytes], str]:
    """Copy ``chunks`` into a spooled temporary file, hashing them on the way."""
    body: IO[bytes] = tempfile.SpooledTemporaryFile(max_size=SPOOL_IN_MEMORY)  # noqa: SIM115
    try:
        digest = _copy_hashed(chunks, body, max_bytes, label)
        body.seek(0)
    except BaseException:
        body.close()  # the temporary file goes with it
        raise
    return body, digest


def _copy_hashed(chunks: Iterable[bytes], body: IO[bytes], max_bytes: int, label: object) -> str:
    digest = hashlib.sha256()
    size = 0
    for chunk in chunks:
        size += len(chunk)
        if size > max_bytes:
            raise FetchError(f"{label} exceeds {max_bytes} bytes")
        digest.update(chunk)
        body.write(chunk)
    return digest.hexdigest()


def _read_file(url: str, max_bytes: int, *, spool: bool = False) -> FetchResult:
    parsed = urlparse(url)
    if parsed.netloc not in ("", "localhost"):
        raise FetchError(f"file:// URLs cannot name a host ({parsed.netloc!r}): {url}")
    path = Path(unquote(parsed.path))
    if spool:
        try:
            with path.open("rb") as handle:
                body, digest = _spool_to_file(
                    iter(lambda: handle.read(_FILE_CHUNK), b""), max_bytes, path
                )
        except OSError as exc:
            raise FetchError(f"cannot read {path}: {exc}") from exc
        return FetchResult.spooled(body, digest)
    data = bytearray()
    try:
        # Read in bounded chunks rather than stat-then-read: no race with the file
        # changing in between, and /dev/zero-style paths stop at the cap.
        with path.open("rb") as handle:
            while chunk := handle.read(_FILE_CHUNK):
                data.extend(chunk)
                if len(data) > max_bytes:
                    raise FetchError(f"{path} exceeds {max_bytes} bytes")
    except OSError as exc:
        raise FetchError(f"cannot read {path}: {exc}") from exc
    return FetchResult("ok", data.decode("utf-8", errors="replace"))
