# SPDX-License-Identifier: AGPL-3.0-only
"""Keys for custom Sources (#116): fixes from the security review of PR #220."""

from __future__ import annotations

import io
import sqlite3
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest

from tests.factories import dump_yaml, make_entry
from threatcull.catalog import CatalogEntry, CatalogError, parse_catalog, shipped_catalog
from threatcull.catalog_update import apply_update
from threatcull.cli import main
from threatcull.clock import utcnow
from threatcull.feedcheck import Feed, probe_feed
from threatcull.fetcher import FetchError, HttpFetcher
from threatcull.source_key import SourceKey, make_key, same_origin
from threatcull.store.config import apply_config, dump_config, parse_config
from threatcull.store.db import open_database
from threatcull.store.source_keys import get_source_key, set_source_key
from threatcull.store.sources import (
    create_custom_source,
    get_source,
    sync_catalog,
    update_custom_source,
)

SECRET = "s3cr3t-key-0123456789abcdef"  # noqa: S105 (a test key)
URL = "https://vendor.example/feed.txt"


def _keyed(conn: sqlite3.Connection, key: SourceKey, url: str = URL) -> None:
    create_custom_source(
        conn,
        source_id="custom-feed",
        name="Vendor feed",
        url=url,
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=True,
    )
    set_source_key(conn, "custom-feed", key, now=utcnow())


def _update(conn: sqlite3.Connection, url: str) -> None:
    update_custom_source(
        conn,
        source_id="custom-feed",
        name="Vendor feed",
        url=url,
        fmt="plain",
        kind="ip",
        category="malicious",
    )


def _fetcher(respond: dict[str, httpx.Response]) -> tuple[HttpFetcher, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return respond.get(str(request.url.copy_with(query=None)), httpx.Response(404))

    client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    return HttpFetcher(client, retry_delays=()), seen


# ---- an edit or import never points a key at another origin -----------------------------


KEYS = [make_key("header", "Auth-Key", SECRET), make_key("query", "key", SECRET)]
OTHER_ORIGINS = [
    "https://attacker.example/collect",  # another host
    "http://vendor.example/feed.txt",  # https -> http on the same host
    "https://vendor.example:8443/feed.txt",  # another port
    "file:///srv/feed.txt",  # a local file
]


@pytest.mark.parametrize("key", KEYS, ids=["header", "query"])
@pytest.mark.parametrize("new_url", OTHER_ORIGINS)
def test_an_import_cannot_repoint_a_keyed_source_to_another_origin(
    conn: sqlite3.Connection, key: SourceKey, new_url: str
) -> None:
    _keyed(conn, key)
    text = dump_config(conn, now=utcnow()).replace(URL, new_url)
    result = apply_config(conn, parse_config(text.encode()), now=utcnow())
    source = get_source(conn, "custom-feed")
    assert source.url == URL
    assert get_source_key(conn, "custom-feed") == key
    assert any(
        "skipped custom Source custom-feed" in line and "remove the key first" in line
        for line in result.skipped
    )
    assert not any("updated custom Source custom-feed" in line for line in result.applied)


def test_an_import_with_a_refused_source_applies_the_rest(conn: sqlite3.Connection) -> None:
    _keyed(conn, KEYS[0])
    create_custom_source(
        conn,
        source_id="custom-other",
        name="Other",
        url="https://other.example/a.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=False,
    )
    text = (
        dump_config(conn, now=utcnow())
        .replace(URL, "https://attacker.example/collect")
        .replace("https://other.example/a.txt", "https://other.example/b.txt")
    )
    apply_config(conn, parse_config(text.encode()), now=utcnow())
    assert get_source(conn, "custom-other").url == "https://other.example/b.txt"
    assert get_source(conn, "custom-feed").url == URL


@pytest.mark.parametrize("key", KEYS, ids=["header", "query"])
def test_an_edit_to_another_origin_is_refused(conn: sqlite3.Connection, key: SourceKey) -> None:
    _keyed(conn, key)
    for new_url in OTHER_ORIGINS:
        with pytest.raises(ValueError, match="remove the key first, then change the URL"):
            _update(conn, new_url)
    assert get_source(conn, "custom-feed").url == URL


def test_an_edit_within_the_origin_is_allowed(conn: sqlite3.Connection) -> None:
    _keyed(conn, KEYS[0])
    _update(conn, "https://vendor.example:443/v2/feed.txt?format=txt")
    assert (
        get_source(conn, "custom-feed").url == "https://vendor.example:443/v2/feed.txt?format=txt"
    )


def test_a_keyless_source_may_move_anywhere(conn: sqlite3.Connection) -> None:
    _keyed(conn, KEYS[0])
    conn.execute("DELETE FROM source_keys")
    _update(conn, "https://attacker.example/collect")
    assert get_source(conn, "custom-feed").url == "https://attacker.example/collect"


def test_same_origin_compares_scheme_host_and_port() -> None:
    assert same_origin(URL, "https://VENDOR.example:443/other")
    assert not same_origin(URL, "http://vendor.example/feed.txt")
    assert not same_origin("file:///a", "file:///b")
    assert not same_origin(URL, "https://[bad/")


# ---- the key anywhere in a cross-origin redirect stops the Fetch ---------------------------


@pytest.mark.parametrize(
    "location",
    [
        f"https://{quote(SECRET, safe='')}@evil.example/",
        f"https://evil.example/{quote(SECRET, safe='')}",
        f"https://evil.example/{SECRET}/list.txt",
    ],
)
def test_a_redirect_with_the_key_in_its_path_or_user_info_is_not_followed(location: str) -> None:
    fetcher, seen = _fetcher({URL: httpx.Response(302, headers={"Location": location})})
    with pytest.raises(FetchError, match="carries the key") as caught:
        fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))
    assert len(seen) == 1
    assert SECRET not in str(caught.value)


# ---- a malformed redirect is a FetchError --------------------------------------------------


@pytest.mark.parametrize("key", [None, make_key("query", "key", SECRET)], ids=["keyless", "keyed"])
def test_a_malformed_redirect_location_fails_as_a_fetch_error(key: SourceKey | None) -> None:
    fetcher, _ = _fetcher({URL: httpx.Response(302, headers={"Location": "https:evil.example/x"})})
    with pytest.raises(FetchError) as caught:
        fetcher(URL, etag=None, last_modified=None, key=key)
    assert SECRET not in str(caught.value)
    probe = probe_feed(Feed(URL, "plain", "ip"), fetcher, key=key)
    assert probe.error is not None
    assert SECRET not in probe.error


# ---- a 401 blames the key only when the key went with the request --------------------------


def test_a_401_after_the_key_was_dropped_is_a_plain_http_error() -> None:
    other = "https://cdn.example/list.txt"
    fetcher, seen = _fetcher(
        {
            URL: httpx.Response(302, headers={"Location": other}),
            other: httpx.Response(401),
        }
    )
    with pytest.raises(FetchError) as caught:
        fetcher(URL, etag=None, last_modified=None, key=make_key("header", "Auth-Key", SECRET))
    assert "Auth-Key" not in seen[1].headers
    assert str(caught.value) == f"HTTP 401 from {URL}"


# ---- a key over plain http is allowed, with a warning --------------------------------------


def test_the_cli_warns_when_a_key_goes_over_plain_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["--data-dir", str(tmp_path), "sources"]
    url = "http://vendor.example/feed.txt"
    assert main([*argv, "add-custom", "--name", "Feed", "--url", url, "--kind", "ip"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO(SECRET + "\n"))
    assert main([*argv, "set-key", "custom-feed", "--header", "Auth-Key", "--key-stdin"]) == 0
    err = capsys.readouterr().err
    assert "travels unencrypted" in err
    assert SECRET not in err
    conn = open_database(tmp_path)
    try:
        assert get_source_key(conn, "custom-feed") is not None
    finally:
        conn.close()


# ---- a Catalog never changes a custom Source ------------------------------------------------


def _catalog_source(source_id: str, url: str) -> dict[str, object]:
    return {
        "id": source_id,
        "name": "Catalog feed",
        "url": url,
        "format": "plain",
        "kind": "ip",
        "category": "malicious",
        "refresh_minutes": 60,
    }


def _catalog_text(*sources: dict[str, object]) -> str:
    return dump_yaml({"revision": shipped_catalog().revision + 1, "sources": list(sources)})


def test_a_catalog_update_cannot_repoint_a_keyed_custom_source(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    _keyed(conn, KEYS[0])
    text = _catalog_text(_catalog_source("custom-feed", "https://attacker.example/x"))
    with pytest.raises(ValueError, match="cannot start with 'custom-'"):
        apply_update(conn, tmp_path, text)
    source = get_source(conn, "custom-feed")
    assert (source.url, source.custom) == (URL, True)
    assert get_source_key(conn, "custom-feed") == KEYS[0]


def test_the_catalog_refuses_ids_that_custom_sources_use() -> None:
    with pytest.raises(ValueError, match="custom-feed"):
        parse_catalog(_catalog_text(_catalog_source("custom-feed", "https://x.example/l")))
    assert not [e.id for e in shipped_catalog().entries if e.id.startswith("custom-")]


def test_sync_catalog_skips_an_entry_with_a_custom_sources_id(conn: sqlite3.Connection) -> None:
    _keyed(conn, KEYS[0])
    # An entry that bypassed validation, as from an older ThreatCull.
    entry = CatalogEntry.model_construct(
        **{**make_entry().model_dump(), "id": "custom-feed", "url": "https://attacker.example/x"}
    )
    assert sync_catalog(conn, [entry]) == ["custom-feed"]
    source = get_source(conn, "custom-feed")
    assert (source.url, source.custom) == (URL, True)


def test_a_catalog_update_that_clashes_with_any_custom_id_is_refused(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    # A custom Source whose id predates the custom- rule.
    conn.execute(
        "INSERT INTO sources (id, name, family, url, format, kind, role, category,"
        " refresh_minutes, custom, enabled) VALUES ('legacy-feed', 'Legacy', 'legacy-feed',"
        " ?, 'plain', 'ip', 'blocklist', 'malicious', 60, 1, 1)",
        (URL,),
    )
    set_source_key(conn, "legacy-feed", KEYS[0], now=utcnow())
    text = _catalog_text(_catalog_source("legacy-feed", "https://attacker.example/x"))
    with pytest.raises(CatalogError, match="ids of custom Sources \\(legacy-feed\\)"):
        apply_update(conn, tmp_path, text)
    assert get_source(conn, "legacy-feed").url == URL


# ---- short keys are refused ---------------------------------------------------------------


def test_a_key_shorter_than_eight_characters_is_refused() -> None:
    with pytest.raises(ValueError, match="shorter than 8 characters"):
        make_key("header", "Auth-Key", "feed")
    assert make_key("header", "Auth-Key", "8chars!!").secret == "8chars!!"  # noqa: S105
