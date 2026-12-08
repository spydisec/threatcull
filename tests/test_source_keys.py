# SPDX-License-Identifier: AGPL-3.0-only
"""Keys for custom Sources (#116): rules, storage, the Fetch and every place a key could leak."""

from __future__ import annotations

import logging
import sqlite3

import httpx
import pytest

from tests.factories import make_entry
from threatcull.clock import utcnow
from threatcull.feedcheck import Feed, probe_feed
from threatcull.fetcher import FetchError, HttpFetcher
from threatcull.fetching import fetch_source
from threatcull.source_key import HIDDEN, SourceKey, make_key, redact
from threatcull.store.errors import PolicyError
from threatcull.store.runs import recent_runs
from threatcull.store.source_keys import (
    NEEDS_KEY_REASON,
    get_source_key,
    key_summaries,
    key_summary,
    mark_needs_key,
    remove_source_key,
    set_source_key,
)
from threatcull.store.sources import (
    create_custom_source,
    get_source,
    sync_catalog,
    update_custom_source,
)

SECRET = "s3cr3t-key/with+chars=0123456789"  # noqa: S105 (a test key)
URL = "https://feeds.example/list.txt"


def _fetcher(handler: httpx.MockTransport) -> HttpFetcher:
    client = httpx.Client(transport=handler, follow_redirects=True)
    return HttpFetcher(client, retry_delays=(), sleep=lambda _: None)


def _recording(
    respond: dict[str, httpx.Response],
) -> tuple[HttpFetcher, list[httpx.Request]]:
    """A fetcher whose transport answers by URL (without the query) and records each request."""
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return respond.get(
            str(request.url.copy_with(query=None)), httpx.Response(404, text="not here")
        )

    return _fetcher(httpx.MockTransport(handle)), seen


def _custom(conn: sqlite3.Connection, url: str = URL, source_id: str = "custom-keyed") -> str:
    create_custom_source(
        conn,
        source_id=source_id,
        name="Keyed feed",
        url=url,
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=True,
    )
    return source_id


# ---- the rules -----------------------------------------------------------------------------


def test_a_header_key_needs_a_valid_header_name() -> None:
    assert make_key("header", " Auth-Key ", f" {SECRET}\n") == SourceKey(
        "header", "Auth-Key", SECRET
    )
    for bad in ("Auth Key", "Auth:Key", "", "X-Kéy", "a" * 101):
        with pytest.raises(ValueError, match="header"):
            make_key("header", bad, SECRET)


@pytest.mark.parametrize(
    "name",
    [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "Cookie",
        "If-None-Match",
        "if-modified-since",
        "Connection",
        "User-Agent",
    ],
)
def test_headers_that_frame_the_request_or_that_threatcull_sets_are_refused(name: str) -> None:
    with pytest.raises(ValueError, match="does not send a key"):
        make_key("header", name, SECRET)


def test_a_key_with_a_line_break_or_control_character_is_refused() -> None:
    for bad in ("abc\r\nX-Injected: 1", "abc\ndef", "abc\x00def", "abc\x7f"):
        with pytest.raises(ValueError, match="control characters"):
            make_key("header", "Auth-Key", bad)


def test_a_header_key_must_be_ascii_but_a_query_key_need_not_be() -> None:
    with pytest.raises(ValueError, match="ASCII"):
        make_key("header", "Auth-Key", "cl\u00e9-secr\u00e8te")
    assert make_key("query", "key", "cl\u00e9-secr\u00e8te").secret == "cl\u00e9-secr\u00e8te"  # noqa: S105


def test_an_empty_or_huge_key_is_refused() -> None:
    with pytest.raises(ValueError, match="enter the key"):
        make_key("header", "Auth-Key", "   ")
    with pytest.raises(ValueError, match="longer than"):
        make_key("header", "Auth-Key", "k" * 5000)


def test_a_query_key_needs_a_plain_parameter_name() -> None:
    assert make_key("query", "api_key", SECRET).name == "api_key"
    for bad in ("api key", "a&b", "a=b", "a#b", ""):
        with pytest.raises(ValueError, match="query parameter"):
            make_key("query", bad, SECRET)
    with pytest.raises(ValueError, match="header or as a query parameter"):
        make_key("cookie", "x", SECRET)


def test_the_key_stays_out_of_its_repr() -> None:
    key = make_key("header", "Auth-Key", SECRET)
    assert SECRET not in repr(key)
    assert "Auth-Key" in repr(key)


def test_only_a_long_key_shows_its_last_four_characters() -> None:
    assert make_key("header", "Auth-Key", SECRET).hint == SECRET[-4:]
    assert make_key("header", "Auth-Key", "short-key").hint == ""


def test_redact_hides_the_key_in_every_url_spelling() -> None:
    key = make_key("query", "key", SECRET)
    text = f"plain {SECRET} quoted s3cr3t-key%2Fwith%2Bchars%3D0123456789 plus {SECRET}"
    cleaned = redact(text, key)
    assert SECRET not in cleaned
    assert "s3cr3t" not in cleaned
    assert cleaned.count(HIDDEN) == 3
    assert redact("no key here", None) == "no key here"


# ---- storage -------------------------------------------------------------------------------


def test_a_custom_source_stores_replaces_and_removes_its_key(conn: sqlite3.Connection) -> None:
    source_id = _custom(conn)
    assert get_source_key(conn, source_id) is None
    set_source_key(conn, source_id, make_key("header", "Auth-Key", SECRET), now=utcnow())
    assert get_source_key(conn, source_id) == SourceKey("header", "Auth-Key", SECRET)
    summary = key_summary(conn, source_id)
    assert summary is not None
    assert (summary.send_as, summary.name, summary.hint) == ("header", "Auth-Key", SECRET[-4:])
    assert SECRET not in repr(summary)

    set_source_key(conn, source_id, make_key("query", "api_key", "other-key"), now=utcnow())
    assert get_source_key(conn, source_id) == SourceKey("query", "api_key", "other-key")
    assert remove_source_key(conn, source_id) is True
    assert remove_source_key(conn, source_id) is False
    assert key_summaries(conn) == {}


def test_the_key_never_sits_in_the_sources_table(conn: sqlite3.Connection) -> None:
    source_id = _custom(conn)
    set_source_key(conn, source_id, make_key("query", "key", SECRET), now=utcnow())
    row = conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,)).fetchone()
    assert SECRET not in " ".join(str(value) for value in tuple(row))
    assert get_source(conn, source_id).url == URL


def test_catalog_and_local_file_sources_take_no_key(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [make_entry(id="cat-a")])
    key = make_key("header", "Auth-Key", SECRET)
    with pytest.raises(PolicyError, match="Catalog Source"):
        set_source_key(conn, "cat-a", key, now=utcnow())
    local = _custom(conn, url="file:///srv/list.txt", source_id="custom-local")
    with pytest.raises(PolicyError, match="local file"):
        set_source_key(conn, local, key, now=utcnow())


def test_a_query_key_refuses_a_url_that_already_has_its_parameter(
    conn: sqlite3.Connection,
) -> None:
    source_id = _custom(conn, url=f"{URL}?key=pasted")
    with pytest.raises(ValueError, match="remove the key parameter"):
        set_source_key(conn, source_id, make_key("query", "key", SECRET), now=utcnow())
    plain = _custom(conn, source_id="custom-plain")
    set_source_key(conn, plain, make_key("query", "key", SECRET), now=utcnow())
    with pytest.raises(ValueError, match="remove the key parameter"):
        update_custom_source(
            conn,
            source_id=plain,
            name="Keyed feed",
            url=f"{URL}?key={SECRET}",
            fmt="plain",
            kind="ip",
            category="malicious",
        )


def test_deleting_a_source_deletes_its_key(conn: sqlite3.Connection) -> None:
    source_id = _custom(conn)
    set_source_key(conn, source_id, make_key("header", "Auth-Key", SECRET), now=utcnow())
    conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))
    assert conn.execute("SELECT COUNT(*) FROM source_keys").fetchone()[0] == 0


def test_adding_a_key_clears_the_needs_a_key_reason(conn: sqlite3.Connection) -> None:
    source_id = _custom(conn)
    mark_needs_key(conn, source_id, "header", "Auth-Key")
    assert get_source(conn, source_id).disabled_reason == NEEDS_KEY_REASON
    set_source_key(conn, source_id, make_key("header", "Auth-Key", SECRET), now=utcnow())
    source = get_source(conn, source_id)
    assert source.disabled_reason is None
    assert source.enabled is False  # the operator enables it


# ---- the fetcher ---------------------------------------------------------------------------


def test_a_header_key_goes_with_the_request() -> None:
    fetcher, seen = _recording({URL: httpx.Response(200, text="45.9.20.1\n")})
    result = fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))
    assert result.read_text() == "45.9.20.1\n"
    assert seen[0].headers["Auth-Key"] == SECRET
    assert seen[0].url.query == b""


def test_a_query_key_is_added_to_the_url_at_request_time() -> None:
    fetcher, seen = _recording({URL: httpx.Response(200, text="45.9.20.1\n")})
    fetcher(f"{URL}?format=txt", etag=None, last_modified=None, key=make_key("query", "k", SECRET))
    assert seen[0].url.params["k"] == SECRET
    assert seen[0].url.params["format"] == "txt"


def test_a_keyless_fetch_sends_no_key() -> None:
    fetcher, seen = _recording({URL: httpx.Response(200, text="45.9.20.1\n")})
    fetcher(URL, etag=None, last_modified=None)
    assert "Auth-Key" not in seen[0].headers


def test_a_redirect_to_another_origin_drops_the_header_key() -> None:
    other = "https://cdn.example/list.txt"
    fetcher, seen = _recording(
        {
            URL: httpx.Response(302, headers={"Location": other}),
            other: httpx.Response(200, text="45.9.20.1\n"),
        }
    )
    key = make_key("header", "Auth-Key", SECRET)
    assert fetcher(URL, etag=None, last_modified=None, key=key).read_text() == "45.9.20.1\n"
    assert [str(r.url) for r in seen] == [URL, other]
    assert seen[0].headers["Auth-Key"] == SECRET
    assert "Auth-Key" not in seen[1].headers


@pytest.mark.parametrize(
    "target",
    [
        "http://feeds.example/list.txt",  # another scheme
        "https://feeds.example:8443/list.txt",  # another port
        "https://evil.example/list.txt",  # another host
    ],
)
def test_any_change_of_scheme_host_or_port_counts_as_another_origin(target: str) -> None:
    fetcher, seen = _recording(
        {
            URL: httpx.Response(301, headers={"Location": target}),
            target: httpx.Response(200, text="45.9.20.1\n"),
        }
    )
    fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Authorization", SECRET))
    assert "Authorization" not in seen[1].headers


def test_a_redirect_within_the_origin_keeps_the_key() -> None:
    moved = "https://feeds.example/v2/list.txt"
    fetcher, seen = _recording(
        {
            URL: httpx.Response(308, headers={"Location": "/v2/list.txt"}),
            moved: httpx.Response(200, text="45.9.20.1\n"),
        }
    )
    fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))
    assert seen[1].headers["Auth-Key"] == SECRET
    fetcher, seen = _recording(
        {
            URL: httpx.Response(308, headers={"Location": "/v2/list.txt"}),
            moved: httpx.Response(200, text="45.9.20.1\n"),
        }
    )
    fetcher(URL, etag=None, last_modified=None, key=make_key("query", "key", SECRET))
    assert seen[1].url.params["key"] == SECRET


def test_a_query_key_echoed_into_a_redirect_elsewhere_is_removed() -> None:
    other = "https://cdn.example/list.txt"
    fetcher, seen = _recording(
        {
            URL: httpx.Response(302, headers={"Location": f"{other}?key={SECRET}&x=1"}),
            other: httpx.Response(200, text="45.9.20.1\n"),
        }
    )
    fetcher(URL, etag=None, last_modified=None, key=make_key("query", "key", SECRET))
    assert "key" not in seen[1].url.params
    assert seen[1].url.params["x"] == "1"


def test_a_redirect_elsewhere_that_hides_the_key_in_another_parameter_is_not_followed() -> None:
    other = "https://cdn.example/list.txt"
    fetcher, seen = _recording(
        {
            URL: httpx.Response(302, headers={"Location": f"{other}?token={SECRET}"}),
            other: httpx.Response(200, text="45.9.20.1\n"),
        }
    )
    with pytest.raises(FetchError, match="carries the key") as caught:
        fetcher(URL, etag=None, last_modified=None, key=make_key("query", "key", SECRET))
    assert [str(r.url.copy_with(query=None)) for r in seen] == [URL]
    assert SECRET not in str(caught.value)


def test_endless_keyed_redirects_stop() -> None:
    fetcher, _ = _recording({URL: httpx.Response(302, headers={"Location": URL})})
    with pytest.raises(FetchError, match="too many redirects"):
        fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_key_says_so_without_the_key(status: int) -> None:
    fetcher, _ = _recording({URL: httpx.Response(status, text="bad key")})
    with pytest.raises(FetchError) as caught:
        fetcher(URL, etag=None, last_modified=None, key=make_key("query", "key", SECRET))
    message = str(caught.value)
    assert f"HTTP {status} from {URL}: the Source refused its key" in message
    assert SECRET not in message
    assert caught.value.__cause__ is None


def test_a_keyless_401_stays_a_plain_http_error() -> None:
    fetcher, _ = _recording({URL: httpx.Response(401)})
    with pytest.raises(FetchError, match=r"^HTTP 401 from https://feeds\.example/list\.txt$"):
        fetcher(URL, etag=None, last_modified=None)


def test_a_transport_error_message_never_holds_the_key() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {request.url}", request=request)

    fetcher = _fetcher(httpx.MockTransport(refuse))
    with pytest.raises(FetchError) as caught:
        fetcher(URL, etag=None, last_modified=None, key=make_key("query", "key", SECRET))
    assert SECRET not in str(caught.value)
    assert HIDDEN in str(caught.value)


def test_httpx_request_logs_leave_out_the_query_string(caplog: pytest.LogCaptureFixture) -> None:
    fetcher, _ = _recording({URL: httpx.Response(200, text="45.9.20.1\n")})
    with caplog.at_level(logging.INFO, logger="httpx"):
        fetcher(URL + "?page=2", etag=None, last_modified=None)
        fetcher(URL, etag=None, last_modified=None, key=make_key("query", "key", SECRET))
    assert "feeds.example/list.txt" in caplog.text  # a download without a key logs its path
    assert "page=2" not in caplog.text
    assert SECRET not in caplog.text


# ---- the Fetch and the feed probe ----------------------------------------------------------


def test_the_fetch_sends_the_stored_key(conn: sqlite3.Connection) -> None:
    source_id = _custom(conn)
    set_source_key(conn, source_id, make_key("header", "Auth-Key", SECRET), now=utcnow())
    fetcher, seen = _recording({URL: httpx.Response(200, text="45.9.20.1\n")})
    outcome = fetch_source(conn, get_source(conn, source_id), fetcher, now=utcnow())
    assert outcome.status == "ok"
    assert seen[0].headers["Auth-Key"] == SECRET


def test_a_failed_keyed_fetch_records_no_key(
    conn: sqlite3.Connection, caplog: pytest.LogCaptureFixture
) -> None:
    source_id = _custom(conn)
    set_source_key(conn, source_id, make_key("query", "key", SECRET), now=utcnow())

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused: {request.url}", request=request)

    with caplog.at_level(logging.DEBUG):
        outcome = fetch_source(
            conn, get_source(conn, source_id), _fetcher(httpx.MockTransport(boom)), now=utcnow()
        )
    assert outcome.status == "failed"
    assert outcome.error is not None
    assert SECRET not in outcome.error
    assert SECRET not in (get_source(conn, source_id).last_error or "")
    assert all(SECRET not in (run.error or "") for run in recent_runs(conn))
    assert SECRET not in caplog.text


def test_a_refused_key_shows_on_the_source(conn: sqlite3.Connection) -> None:
    source_id = _custom(conn)
    set_source_key(conn, source_id, make_key("header", "Auth-Key", SECRET), now=utcnow())
    fetcher, _ = _recording({URL: httpx.Response(403)})
    fetch_source(conn, get_source(conn, source_id), fetcher, now=utcnow())
    error = get_source(conn, source_id).last_error or ""
    assert "the Source refused its key" in error
    assert SECRET not in error


def test_the_feed_probe_sends_the_key_and_hides_it_in_errors() -> None:
    feed = Feed(URL, "plain", "ip")
    key = make_key("query", "key", SECRET)
    fetcher, seen = _recording({URL: httpx.Response(200, text="45.9.20.1\n")})
    assert probe_feed(feed, fetcher, key=key).valid == 1
    assert seen[0].url.params["key"] == SECRET

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused: {request.url}", request=request)

    probe = probe_feed(feed, _fetcher(httpx.MockTransport(boom)), key=key)
    assert probe.error is not None
    assert SECRET not in probe.error
