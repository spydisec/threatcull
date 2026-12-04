# SPDX-License-Identifier: AGPL-3.0-only
"""ASGI middleware and handlers for every response: security headers, body limit, 500 page."""

from __future__ import annotations

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from threatcull import listfile
from threatcull.catalog_update import MAX_CATALOG_BYTES
from threatcull.store.config import MAX_CONFIG_BYTES

# Homelab / air-gapped first: no Host/Origin/Referer checks, plain HTTP by
# default. These four headers apply to every response (see global constraints).
_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


class SecurityHeadersMiddleware:
    """Attach the standard security headers to every HTTP response.

    A plain ASGI middleware (not ``BaseHTTPMiddleware``): it wraps ``send`` and
    injects the headers into the ``http.response.start`` message, which covers
    normal and streamed responses, including ones built by exception handlers
    registered on the app. It does NOT cover the response Starlette's own
    ``ServerErrorMiddleware`` sends for a truly unhandled exception when no
    ``Exception`` handler is registered: that middleware always wraps outside
    every user middleware (by ASGI/Starlette design) and sends its fallback
    500 straight to the raw ASGI ``send``, bypassing this middleware entirely.
    ``create_app`` closes that gap by registering
    :func:`unhandled_exception_response` as the handler for the base
    ``Exception`` class, which sets these same headers directly on the
    response object it returns.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


# Room for the form fields beside an upload and the multipart framing.
REQUEST_OVERHEAD_BYTES = 64 * 1024
# The largest upload the web UI takes (a list, a configuration file or a Catalog file)
# plus the overhead. Each upload limit stays with the module that parses that file.
MAX_REQUEST_BYTES = (
    max(listfile.MAX_BYTES, MAX_CONFIG_BYTES, MAX_CATALOG_BYTES) + REQUEST_OVERHEAD_BYTES
)


class BodySizeLimitMiddleware:
    """Refuse a request body larger than ``MAX_REQUEST_BYTES`` with 413.

    FastAPI reads a form body before any dependency runs, so without this an
    anonymous client could make the server spool any amount to disk before the
    login or CSRF check rejects it. A declared Content-Length over the limit is
    refused before any byte is read; a chunked body is counted as it arrives
    and refused once it crosses the limit. Each upload keeps its own, tighter
    limit and message.
    """

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_REQUEST_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = Headers(scope=scope).get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            await self._too_large()(scope, receive, send)
            return
        seen = 0

        async def counting_receive() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    # FastAPI re-raises an HTTPException from body parsing, so the
                    # app's exception handling turns this into the 413 response.
                    raise HTTPException(413, self._message())
            return message

        await self.app(scope, counting_receive, send)

    def _message(self) -> str:
        return f"Request body larger than {self.max_bytes // 1024} KiB"

    def _too_large(self) -> Response:
        return PlainTextResponse(self._message(), status_code=413)


async def unhandled_exception_response(request: Request, exc: Exception) -> Response:
    """The security-headers equivalent of Starlette's default 500 response.

    Registered for the base ``Exception`` class, this becomes the ``handler``
    ``ServerErrorMiddleware`` calls for an exception no other handler caught.
    ServerErrorMiddleware sends whatever response object this returns via the
    raw ASGI ``send`` (bypassing ``SecurityHeadersMiddleware``), so the headers
    are set here directly instead of relying on that middleware.
    """
    del request, exc  # Nothing route/exception-specific belongs in the response.
    response = PlainTextResponse("Internal Server Error", status_code=500)
    for name, value in _SECURITY_HEADERS.items():
        response.headers[name] = value
    return response
