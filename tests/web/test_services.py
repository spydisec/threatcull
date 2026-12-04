# SPDX-License-Identifier: AGPL-3.0-only
import logging
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI

from threatcull.web.app import create_app
from threatcull.web.jobs import PipelineRunner
from threatcull.web.scheduler import Scheduler
from threatcull.web.services import WebServices, app_services, install_services, web_services


def _app(tmp_path: Path) -> FastAPI:
    return create_app(tmp_path, start_scheduler=False)


def test_create_app_installs_services_for_its_data_dir(tmp_path: Path) -> None:
    services = app_services(_app(tmp_path))
    assert services.data_dir == tmp_path
    assert isinstance(services.runner, PipelineRunner)
    assert services.start_scheduler is False
    assert services.scheduler is None
    assert services.trusted_proxies == ()


def test_services_are_frozen(tmp_path: Path) -> None:
    services = app_services(_app(tmp_path))
    with pytest.raises(FrozenInstanceError):
        services.data_dir = tmp_path / "elsewhere"  # type: ignore[misc]


def test_install_services_replaces_what_app_services_returns(tmp_path: Path) -> None:
    app = _app(tmp_path)
    changed = replace(app_services(app), catalog_downloader=lambda: "catalog")
    install_services(app, changed)
    assert app_services(app) is changed


def test_web_services_reads_the_requests_app(tmp_path: Path) -> None:
    app = _app(tmp_path)
    request: Any = SimpleNamespace(app=app)
    assert web_services(request) is app_services(app)


def test_with_scheduler_points_the_hook_at_its_rescan(tmp_path: Path) -> None:
    services = app_services(_app(tmp_path))
    scheduler = Scheduler(tmp_path, services.runner)
    started = services.with_scheduler(scheduler)
    assert started.scheduler is scheduler
    assert started.on_sources_changed == scheduler.source_changed
    assert services.scheduler is None  # the original record is unchanged
    stopped = started.with_scheduler(None)
    assert stopped.scheduler is None
    assert stopped.on_sources_changed != scheduler.source_changed
    stopped.on_sources_changed()  # the no-op hook, safe to call without a scheduler


def test_notify_sources_changed_calls_the_hook(tmp_path: Path) -> None:
    calls: list[None] = []
    services: WebServices = replace(
        app_services(_app(tmp_path)), on_sources_changed=lambda: calls.append(None)
    )
    services.notify_sources_changed()
    assert calls == [None]


def test_notify_sources_changed_logs_a_failing_hook(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    def broken() -> None:
        raise RuntimeError("rescan failed")

    services = replace(app_services(_app(tmp_path)), on_sources_changed=broken)
    with caplog.at_level(logging.ERROR, logger="threatcull.web.services"):
        services.notify_sources_changed()
    assert "rescan after a Source change failed" in caplog.text
