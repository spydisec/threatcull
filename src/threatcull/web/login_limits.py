# SPDX-License-Identifier: AGPL-3.0-only
"""The login rate limiter: how many login attempts each client address may start."""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from threatcull.web.proxies import parse_ip

IPV6_CLIENT_PREFIX = 64


def rate_limit_key(ip: str) -> str:
    """The bucket a client address is counted in.

    IPv4: the address itself. IPv6: its /64, since one host usually holds a
    whole /64 and could otherwise rotate addresses to reset its budget.
    Anything that isn't an address (e.g. ``"unknown"``) is used as-is.
    """
    address = parse_ip(ip)
    if isinstance(address, ipaddress.IPv6Address):
        network = ipaddress.IPv6Network((address, IPV6_CLIENT_PREFIX), strict=False)
        return str(network)
    return str(address) if address is not None else ip


class LoginRateLimiter:
    """In-memory, per-IP sliding window of login attempts; thread-safe.

    IPv6 clients are counted per /64 (see :func:`rate_limit_key`).

    :meth:`try_begin` reserves an attempt atomically *before* the password is
    checked, so parallel requests can't slip past the limit: at most
    ``max_failures`` attempts per IP start within ``window_seconds``. A
    successful login clears the IP (:meth:`succeeded`); a failed one keeps its
    reservation. Refused attempts are not recorded, so a block lifts once the
    oldest attempt leaves the window.

    Memory is bounded: at most ``max_tracked`` IPs (least recently seen are
    evicted first), and expired IPs are swept at most once per
    ``sweep_interval`` seconds.
    """

    def __init__(
        self,
        *,
        max_failures: int = 5,
        window_seconds: float = 300.0,
        max_tracked: int = 10_000,
        sweep_interval: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_tracked = max_tracked
        self.sweep_interval = sweep_interval
        self._clock = clock
        self._lock = threading.Lock()
        self._attempts: OrderedDict[str, deque[float]] = OrderedDict()
        self._last_sweep = clock()

    def _expire(self, ip: str, now: float) -> int:
        """Drop ``ip``'s attempts outside the window; returns what is left.

        Caller holds the lock.
        """
        stamps = self._attempts.get(ip)
        if stamps is None:
            return 0
        while stamps and stamps[0] <= now - self.window_seconds:
            stamps.popleft()
        if not stamps:
            del self._attempts[ip]
        return len(stamps)

    def _maybe_sweep(self, now: float) -> None:
        if now - self._last_sweep < self.sweep_interval:
            return
        self._last_sweep = now
        for ip in list(self._attempts):
            self._expire(ip, now)

    def try_begin(self, ip: str) -> bool:
        """Reserve one login attempt for ``ip``; ``False`` if it is blocked."""
        ip = rate_limit_key(ip)
        with self._lock:
            now = self._clock()
            self._maybe_sweep(now)
            if self._expire(ip, now) >= self.max_failures:
                return False
            self._attempts.setdefault(ip, deque()).append(now)
            self._attempts.move_to_end(ip)
            while len(self._attempts) > self.max_tracked:
                self._attempts.popitem(last=False)
            return True

    def release(self, ip: str) -> None:
        """Give back the attempt the last ``try_begin`` reserved for ``ip``.

        For a login refused before any password was checked, so a busy server
        doesn't lock out a client that never guessed.
        """
        ip = rate_limit_key(ip)
        with self._lock:
            stamps = self._attempts.get(ip)
            if stamps:
                stamps.pop()
                if not stamps:
                    del self._attempts[ip]

    def succeeded(self, ip: str) -> None:
        """A login from ``ip`` worked: forget its attempts (its whole /64 for IPv6)."""
        ip = rate_limit_key(ip)
        with self._lock:
            self._attempts.pop(ip, None)
