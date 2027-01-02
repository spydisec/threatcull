# SPDX-License-Identifier: AGPL-3.0-only
"""Which addresses a download may connect to.

ThreatCull downloads from inside the operator's network, so a Catalog entry or a redirect
could point it at a router, a NAS or a cloud metadata service. The check sits where the
connection is made: it covers the first address and every redirect, and the connection goes
to the very address that passed, so a name cannot change between check and use.

A download may reach public addresses. One of the operator's own Sources may also use a
private address, and an internal server may redirect to another. A public site may not
redirect to a private address. ``never_allowed`` addresses are refused for every Source.

A download through a proxy (``HTTP_PROXY``, ``HTTPS_PROXY``) is not checked: the proxy
looks up the name.
"""

from __future__ import annotations

import contextlib
import contextvars
import ipaddress
import socket
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import httpcore
import httpx

# Cloud metadata services outside the link-local range (AWS over IPv6, Alibaba Cloud).
_METADATA = frozenset(
    {ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("100.100.100.200")}
)
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class RefusedAddressError(Exception):
    """The download would connect to an address it may not use."""


def _parse(text: str) -> _Address:
    """The address ``text`` leads to: an IPv6 address that wraps an IPv4 one counts as that."""
    address = ipaddress.ip_address(text)
    if isinstance(address, ipaddress.IPv6Address):
        if address in _NAT64:
            return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        return address.ipv4_mapped or address.sixtofour or address
    return address


def is_public(text: str) -> bool:
    address = _parse(text)
    return address.is_global and not address.is_multicast and not address.is_reserved


def never_allowed(text: str) -> bool:
    """Link-local (cloud metadata lives there), unspecified, multicast and reserved addresses."""
    address = _parse(text)
    if address.is_loopback:  # ``::1`` sits in a reserved range
        return False
    return (
        address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
        or address in _METADATA
    )


@dataclass(slots=True)
class _Route:
    """One download's hops so far. ``private_next``: the next may use a private address."""

    private_next: bool = False


_ALLOWED: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "threatcull_private_allowed", default=False
)
_ROUTE: contextvars.ContextVar[_Route | None] = contextvars.ContextVar(
    "threatcull_download_route", default=None
)


@contextlib.contextmanager
def private_addresses_allowed(allowed: bool = True) -> Iterator[None]:
    """Downloads in this block may start at a private address: the operator gave the URL."""
    token = _ALLOWED.set(allowed)
    try:
        yield
    finally:
        _ALLOWED.reset(token)


@contextlib.contextmanager
def download() -> Iterator[None]:
    """One download with its redirects."""
    token = _ROUTE.set(_Route(private_next=_ALLOWED.get()))
    try:
        yield
    finally:
        _ROUTE.reset(token)


def _resolve(host: str, port: int) -> list[Any]:
    return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)


class _GuardedBackend(httpcore.SyncBackend):
    """Resolves a name itself and connects to an address the download may use."""

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        try:
            found = list(dict.fromkeys(str(info[4][0]) for info in _resolve(host, port)))
        except (OSError, UnicodeError) as exc:
            raise httpcore.ConnectError(str(exc)) from exc
        route = _ROUTE.get() or _Route()
        usable = [
            address
            for address in found
            if is_public(address) or (route.private_next and not never_allowed(address))
        ]
        if not usable:
            raise RefusedAddressError(
                f"{host} points to a private address ({', '.join(found)}), "
                "which a Catalog list or a redirect from a public site may not use"
            )
        for position, address in enumerate(usable, start=1):
            try:
                stream = super().connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout):
                if position == len(usable):
                    raise
            else:
                route.private_next = route.private_next and not is_public(address)
                return stream
        raise httpcore.ConnectError(f"no address for {host}")


# No connection outlives its request: a Source must not reuse one that only another may open.
LIMITS = httpx.Limits(max_keepalive_connections=0)


def guard(client: httpx.Client) -> None:
    """Check every direct connection ``client`` makes; proxied ones stay as they are.

    httpx has no option for the connection backend, and passing a transport would turn
    the proxy settings from the environment off.
    """
    client._transport._pool._network_backend = _GuardedBackend()  # type: ignore[attr-defined]
