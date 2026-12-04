# SPDX-License-Identifier: AGPL-3.0-only
"""The objects one web app shares between its requests, in one typed record.

``create_app`` builds a ``WebServices`` and installs it on the app; routes,
dependencies and the lifespan read it through ``web_services(request)`` or
``app_services(app)``. Nothing else is kept on ``app.state``. The record is
frozen: a change (the lifespan starting the scheduler, a test swapping in a
fake) installs a new copy made with ``dataclasses.replace``.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request

from threatcull.fetcher import Fetcher
from threatcull.home_detect import HomeDetector
from threatcull.web.jobs import PipelineRunner
from threatcull.web.login_limits import LoginRateLimiter
from threatcull.web.proxies import TrustedProxies
from threatcull.web.scheduler import Scheduler

__all__ = ["WebServices", "app_services", "install_services", "web_services"]

log = logging.getLogger(__name__)


def _no_op() -> None:
    return None


@dataclass(frozen=True)
class WebServices:
    """What the routes of one app share: its data directory, runner, scheduler and seams."""

    data_dir: Path
    # One runner per app: "Run now", force Compile and the scheduler share its
    # lock, so only one pipeline run happens at a time.
    runner: PipelineRunner
    # Whether the lifespan starts the built-in scheduler (tests turn it off).
    start_scheduler: bool
    login_limiter: LoginRateLimiter
    # Bounds how many password checks run at once (see routes/auth.py).
    login_verify_slots: threading.BoundedSemaphore
    # The peers whose forwarded headers ThreatCull believes: the login rate limiter's
    # client address, and the scheme and host the feed URLs show.
    trusted_proxies: TrustedProxies
    # The Allowlist "Detect" button reads local files only; the public-IP Fetcher
    # is built (and api.ipify.org contacted) only when an operator presses its button.
    home_detector: HomeDetector
    public_ip_fetcher_factory: Callable[[], Fetcher]
    # Downloads the newest Catalog text; tests swap in a fake.
    catalog_downloader: Callable[[], str]
    # The running scheduler, while the lifespan has one; else ``None``.
    scheduler: Scheduler | None = None
    # Called after the web app changes the Source list (enable or disable, a custom
    # Source added, a Catalog update or upload, a settings import); the lifespan
    # points it at the running scheduler's rescan.
    on_sources_changed: Callable[[], None] = _no_op

    def with_scheduler(self, scheduler: Scheduler | None) -> WebServices:
        """A copy that uses ``scheduler``, with ``on_sources_changed`` set to its rescan.

        ``None`` gives a copy without a scheduler, whose hook does nothing.
        """
        hook = scheduler.source_changed if scheduler is not None else _no_op
        return replace(self, scheduler=scheduler, on_sources_changed=hook)

    def notify_sources_changed(self) -> None:
        """Call ``on_sources_changed`` (the scheduler's rescan).

        The Source change is already committed when this runs, so a failing
        rescan is logged, never turned into an error response.
        """
        try:
            self.on_sources_changed()
        except Exception:
            log.exception("rescan after a Source change failed")


def install_services(app: Starlette, services: WebServices) -> None:
    """Make ``services`` the record that ``app_services(app)`` returns from now on."""
    app.state.services = services


def app_services(app: Starlette) -> WebServices:
    """The ``WebServices`` installed on ``app`` by ``create_app``."""
    services: WebServices = app.state.services
    return services


def web_services(request: Request) -> WebServices:
    """The ``WebServices`` of the app serving ``request``."""
    return app_services(request.app)
