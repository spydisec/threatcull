# SPDX-License-Identifier: AGPL-3.0-only
"""``netguard``: which addresses a download may connect to."""

from __future__ import annotations

import socket
import sqlite3
from datetime import datetime
from typing import Any

import httpcore
import pytest

from tests.factories import make_entry
from tests.fixture_server import FixtureServer
from threatcull import netguard
from threatcull.fetcher import FetchError, HttpFetcher, make_client
from threatcull.fetching import fetch_all
from threatcull.netguard import private_addresses_allowed
from threatcull.store.sources import add_custom_source, get_source, set_enabled, sync_catalog

HOSTS = {
    "public.example": ["93.184.216.34"],
    "cdn.example": ["151.101.1.1"],
    "nas.lan": ["192.168.1.20"],
    "files.lan": ["10.0.0.9"],
    "metadata.example": ["169.254.169.254"],
    "mixed.example": ["192.168.1.20", "93.184.216.34"],
}
LIST = b"45.9.20.1\n"


@pytest.fixture
def connected(
    monkeypatch: pytest.MonkeyPatch,
    fixture_server: FixtureServer,
    real_address_rules: None,
) -> list[str]:
    """The addresses downloads connected to. Each one leads to the fixture server."""
    seen: list[str] = []
    connect = httpcore.SyncBackend.connect_tcp

    def resolve(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        if host not in HOSTS:
            raise socket.gaierror("unknown host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in HOSTS[host]]

    def to_fixture_server(self: Any, host: str, port: int, **kwargs: Any) -> Any:
        seen.append(host)
        return connect(self, "127.0.0.1", fixture_server.port, **kwargs)

    monkeypatch.setattr(netguard, "_resolve", resolve)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", to_fixture_server)
    return seen


def _get(url: str, *, own: bool = False) -> str:
    fetch = HttpFetcher(retry_delays=())
    with private_addresses_allowed(own):
        return fetch(url, etag=None, last_modified=None).read_text()


def _add_own(conn: sqlite3.Connection, url: str) -> str:
    source = add_custom_source(
        conn,
        source_id="custom-own",
        name="My list",
        url=url,
        fmt="plain",
        kind="ip",
        category="malicious",
    )
    set_enabled(conn, source.id, True)
    return source.id


def _redirect(server: FixtureServer, path: str, to: str) -> None:
    server.add(path, (302, b"", {"Location": to}))


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.20",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "::",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.168.1.20",
        "64:ff9b::c0a8:114",
        "2002:c0a8:114::1",
    ],
)
def test_these_addresses_are_not_public(address: str, real_address_rules: None) -> None:
    assert not netguard.is_public(address)


@pytest.mark.parametrize(
    "address", ["93.184.216.34", "2606:4700::1111", "::ffff:93.184.216.34", "64:ff9b::5db8:d822"]
)
def test_these_addresses_are_public(address: str, real_address_rules: None) -> None:
    assert netguard.is_public(address)


def test_a_public_list_downloads_and_follows_public_redirects(
    connected: list[str], fixture_server: FixtureServer
) -> None:
    _redirect(fixture_server, "/list", "http://cdn.example/real")
    fixture_server.add("/real", (200, LIST, {}))
    assert _get("http://public.example/list") == LIST.decode()
    assert connected == ["93.184.216.34", "151.101.1.1"]


@pytest.mark.parametrize("own", [False, True])
def test_a_public_site_cannot_redirect_to_a_private_address(
    connected: list[str], fixture_server: FixtureServer, own: bool
) -> None:
    _redirect(fixture_server, "/list", "http://nas.lan/admin")
    fixture_server.add("/admin", (200, LIST, {}))
    with pytest.raises(FetchError, match=r"nas\.lan points to a private address \(192\."):
        _get("http://public.example/list", own=own)
    assert connected == ["93.184.216.34"]


def test_only_your_own_list_may_use_a_private_address(
    connected: list[str], fixture_server: FixtureServer
) -> None:
    fixture_server.add("/list", (200, LIST, {}))
    with pytest.raises(FetchError, match="private address"):
        _get("http://nas.lan/list")
    assert connected == []
    assert _get("http://nas.lan/list", own=True) == LIST.decode()


@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.5",
        "172.16.4.2",
        "192.168.1.20",
        "127.0.0.1",
        "fd12:3456::5",
        "100.101.102.103",  # Tailscale
        "fd7a:115c:a1e0::5",  # Tailscale over IPv6
    ],
)
def test_your_own_list_may_sit_on_a_lan_or_tailscale_address(
    connected: list[str],
    fixture_server: FixtureServer,
    monkeypatch: pytest.MonkeyPatch,
    address: str,
) -> None:
    monkeypatch.setitem(HOSTS, "box.example", [address])
    fixture_server.add("/list", (200, LIST, {}))
    with pytest.raises(FetchError, match="private address"):
        _get("http://box.example/list")
    assert _get("http://box.example/list", own=True) == LIST.decode()
    assert connected == [address]


def test_an_internal_server_may_redirect_to_another(
    connected: list[str], fixture_server: FixtureServer
) -> None:
    _redirect(fixture_server, "/list", "http://files.lan/real")
    fixture_server.add("/real", (200, LIST, {}))
    assert _get("http://nas.lan/list", own=True) == LIST.decode()
    assert connected == ["192.168.1.20", "10.0.0.9"]


def test_going_out_to_a_public_site_ends_the_private_access(
    connected: list[str], fixture_server: FixtureServer
) -> None:
    _redirect(fixture_server, "/list", "http://public.example/hop")
    _redirect(fixture_server, "/hop", "http://files.lan/real")
    with pytest.raises(FetchError, match="private address"):
        _get("http://nas.lan/list", own=True)
    assert connected == ["192.168.1.20", "93.184.216.34"]


def test_cloud_metadata_is_refused_for_every_list(connected: list[str]) -> None:
    with pytest.raises(FetchError, match=r"169\.254\.169\.254"):
        _get("http://metadata.example/latest", own=True)
    assert connected == []


@pytest.mark.parametrize(
    "address",
    ["169.254.169.254", "fd00:ec2::254", "100.100.100.200", "0.0.0.0"],  # noqa: S104
)
def test_these_addresses_are_always_refused(address: str, real_address_rules: None) -> None:
    assert netguard.never_allowed(address)


def test_a_name_with_both_kinds_connects_to_the_public_address(
    connected: list[str], fixture_server: FixtureServer
) -> None:
    fixture_server.add("/list", (200, LIST, {}))
    assert _get("http://mixed.example/list") == LIST.decode()
    assert connected == ["93.184.216.34"]


def test_a_connection_is_not_reused_by_a_list_that_may_not_open_it(
    connected: list[str], fixture_server: FixtureServer
) -> None:
    fixture_server.keep_connections()
    fixture_server.add("/list", (200, LIST, {}))
    with make_client() as client:
        fetch = HttpFetcher(client, retry_delays=())
        with private_addresses_allowed(True):
            fetch("http://nas.lan/list", etag=None, last_modified=None)
        with pytest.raises(FetchError, match="private address"):
            fetch("http://nas.lan/list", etag=None, last_modified=None)


def test_a_refusal_is_not_retried(connected: list[str]) -> None:
    waits: list[float] = []
    fetch = HttpFetcher(sleep=waits.append)
    with pytest.raises(FetchError, match="private address"):
        fetch("http://nas.lan/list", etag=None, last_modified=None)
    assert waits == []


def test_an_unknown_host_is_still_a_connection_error(connected: list[str]) -> None:
    with pytest.raises(FetchError, match="ConnectError"):
        _get("http://nowhere.example/list")


def test_a_fetch_refuses_the_catalog_list_and_keeps_going(
    connected: list[str], fixture_server: FixtureServer, conn: sqlite3.Connection, now: datetime
) -> None:
    fixture_server.add("/list", (200, LIST, {}))
    sync_catalog(conn, [make_entry(id="bad", url="http://nas.lan/list", default_enabled=True)])
    own = _add_own(conn, "http://nas.lan/list")
    outcomes = {o.source_id: o for o in fetch_all(conn, HttpFetcher(spool=True), now=now)}
    assert outcomes["bad"].status == "failed"
    assert "private address" in (outcomes["bad"].error or "")
    assert outcomes[own].status == "ok"
    assert get_source(conn, "bad").last_error


def test_a_configured_proxy_still_carries_the_downloads(
    monkeypatch: pytest.MonkeyPatch, fixture_server: FixtureServer, real_address_rules: None
) -> None:
    monkeypatch.setenv("HTTP_PROXY", fixture_server.url(""))
    monkeypatch.delenv("NO_PROXY", raising=False)
    fixture_server.add("http://public.example/list", (200, LIST, {}))
    assert _get("http://public.example/list") == LIST.decode()
