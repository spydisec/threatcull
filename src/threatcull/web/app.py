# SPDX-License-Identifier: AGPL-3.0-only
"""FastAPI application factory."""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, RedirectResponse, Response

from threatcull.catalog_update import download_catalog
from threatcull.datadir import ensure_data_dir, imports_dir
from threatcull.home_detect import detect_candidates, public_ip_fetcher
from threatcull.store.users import warm_up as warm_up_password_checks
from threatcull.web.csrf import CsrfError
from threatcull.web.deps import LoginRequiredError, is_api_path
from threatcull.web.jobs import PipelineRunner
from threatcull.web.login_limits import LoginRateLimiter
from threatcull.web.middleware import (
    BodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
    unhandled_exception_response,
)
from threatcull.web.proxies import ForwardedHeadersMiddleware, parse_trusted_proxies
from threatcull.web.routes import (
    allowlist,
    api,
    auth,
    dashboard,
    feeds,
    health,
    lookup,
    outputs,
    runs,
    settings,
    sources,
)
from threatcull.web.scheduler import Scheduler
from threatcull.web.services import WebServices, app_services, install_services
from threatcull.web.session import load_or_create_secret
from threatcull.web.templating import STATIC_DIR, render

__all__ = ["SESSION_COOKIE", "SESSION_MAX_AGE", "create_app"]

SESSION_COOKIE = "threatcull_session"
SESSION_MAX_AGE = 12 * 60 * 60  # seconds
BUSY_RETRY_AFTER = 30  # seconds; a locked write already waited store.db.BUSY_TIMEOUT_S


async def _login_required_response(request: Request, exc: Exception) -> Response:
    del request, exc
    return RedirectResponse("/login", status_code=303)


async def _csrf_expired_response(request: Request, exc: Exception) -> Response:
    del exc  # nothing request-specific belongs in this page
    response = render(request, "csrf_expired.html", status_code=403)
    if request.headers.get("HX-Request") == "true":
        # htmx swaps no 403, so the click would do nothing visible: reload the page
        # instead, which shows the login page when the session has expired.
        response.headers["HX-Refresh"] = "true"
    return response


# The pages' own words for the errors routing raises before any route runs.
_PAGE_ERRORS = {
    404: ("Not found", "There is no page at this address."),
    405: ("Not found", "This address takes a form, not a page visit."),
}


async def _page_error_response(request: Request, exc: Exception) -> Response:
    """An unknown page or wrong method: an HTML page in the app layout, JSON under /api/."""
    if not isinstance(exc, StarletteHTTPException):  # pragma: no cover - registered for it
        return await unhandled_exception_response(request, exc)
    page = _PAGE_ERRORS.get(exc.status_code)
    if page is None or is_api_path(request.url.path):
        return await http_exception_handler(request, exc)
    heading, message = page
    context = {"heading": heading, "message": message}
    return render(
        request,
        "not_found.html",
        context,
        status_code=exc.status_code,
        headers=dict(exc.headers or {}),
    )


async def _database_busy_response(request: Request, exc: Exception) -> Response:
    """A write that waited out the busy timeout: 503 with a retry hint, not a 500."""
    if not isinstance(exc, sqlite3.OperationalError) or "locked" not in str(exc):
        return await unhandled_exception_response(request, exc)
    headers = {"Retry-After": str(BUSY_RETRY_AFTER)}
    if is_api_path(request.url.path):
        return JSONResponse(
            {"detail": "database busy; try again shortly"}, status_code=503, headers=headers
        )
    return render(request, "busy.html", status_code=503, headers=headers)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start the built-in scheduler (if asked) for the app's lifetime."""
    services = app_services(app)
    scheduler: Scheduler | None = None
    if services.start_scheduler:
        scheduler = Scheduler(services.data_dir, services.runner)
        scheduler.start()
        install_services(app, services.with_scheduler(scheduler))
    try:
        yield
    finally:
        if scheduler is not None:
            install_services(app, app_services(app).with_scheduler(None))
            scheduler.shutdown()


def create_app(
    data_dir: Path,
    *,
    start_scheduler: bool = True,
    secure_cookies: bool = False,
    trusted_proxies: Iterable[str] = (),
) -> FastAPI:
    """Build the ThreatCull web application rooted at ``data_dir``.

    With ``start_scheduler`` the app's lifespan runs the built-in scheduler
    (periodic Fetches and Compiles); tests pass ``False`` to keep it off.
    ``secure_cookies`` sets the session cookie's ``Secure`` flag (HTTPS via a
    reverse proxy). ``trusted_proxies`` (IPs or CIDRs) are the peers whose
    forwarded headers ThreatCull believes: the login rate limiter reads the client
    address from ``X-Forwarded-For``, and ``ForwardedHeadersMiddleware`` takes the
    scheme and host from them, which sets the feed URLs the pages show. By default,
    none.
    """
    app = FastAPI(
        title="ThreatCull", docs_url=None, redoc_url=None, openapi_url=None, lifespan=_lifespan
    )
    ensure_data_dir(data_dir)
    # Where web-added file:// Sources read from (air-gap: drop feed files here).
    imports_dir(data_dir).mkdir(parents=True, exist_ok=True)
    secret_key = load_or_create_secret(data_dir)
    proxies = parse_trusted_proxies(trusted_proxies)
    install_services(
        app,
        WebServices(
            data_dir=data_dir,
            runner=PipelineRunner(data_dir),
            start_scheduler=start_scheduler,
            login_limiter=LoginRateLimiter(),
            login_verify_slots=auth.new_verify_slots(),
            trusted_proxies=proxies,
            home_detector=detect_candidates,
            public_ip_fetcher_factory=public_ip_fetcher,
            catalog_downloader=download_catalog,
        ),
    )
    warm_up_password_checks()  # no first-login timing tell for unknown usernames
    # Covers the one response SecurityHeadersMiddleware can't reach: Starlette's
    # own fallback 500 for a truly unhandled exception (see middleware.py).
    app.add_exception_handler(Exception, unhandled_exception_response)
    app.add_exception_handler(LoginRequiredError, _login_required_response)
    app.add_exception_handler(CsrfError, _csrf_expired_response)
    app.add_exception_handler(sqlite3.OperationalError, _database_busy_response)
    app.add_exception_handler(StarletteHTTPException, _page_error_response)
    # Homelab first: plain HTTP on a bare IP works, so no Secure flag unless
    # `serve --secure-cookies` asks for it.
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret_key.hex(),
        session_cookie=SESSION_COOKIE,
        max_age=SESSION_MAX_AGE,
        same_site="strict",
        https_only=secure_cookies,
    )
    app.add_middleware(BodySizeLimitMiddleware)  # inside the headers, so a 413 gets them
    app.add_middleware(SecurityHeadersMiddleware)
    if proxies:
        # Outermost, so every route and middleware sees the proxy's scheme/host.
        app.add_middleware(ForwardedHeadersMiddleware, trusted=proxies)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(sources.router)
    app.include_router(outputs.router)
    app.include_router(runs.router)
    app.include_router(lookup.router)
    app.include_router(allowlist.router)
    app.include_router(settings.router)
    app.include_router(api.router)
    app.include_router(feeds.router)
    return app
