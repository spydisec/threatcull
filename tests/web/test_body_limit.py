# SPDX-License-Identifier: AGPL-3.0-only
import asyncio
from collections.abc import Iterator

from fastapi.testclient import TestClient
from starlette.types import Message, Receive, Scope, Send

from threatcull.catalog_update import MAX_CATALOG_BYTES
from threatcull.listfile import MAX_BYTES
from threatcull.store.config import MAX_CONFIG_BYTES
from threatcull.web.middleware import (
    MAX_REQUEST_BYTES,
    REQUEST_OVERHEAD_BYTES,
    BodySizeLimitMiddleware,
)


def test_the_request_limit_leaves_room_for_every_upload() -> None:
    for upload_limit in (MAX_BYTES, MAX_CONFIG_BYTES, MAX_CATALOG_BYTES):
        assert upload_limit + REQUEST_OVERHEAD_BYTES <= MAX_REQUEST_BYTES
    assert MAX_REQUEST_BYTES == 1024 * 1024 + 64 * 1024  # 1 MiB plus 64 KiB, as documented


def test_an_oversized_declared_body_is_refused_before_login(client: TestClient) -> None:
    response = client.post(
        "/login",
        content=b"x" * (MAX_REQUEST_BYTES + 1),
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 413
    assert response.headers["X-Frame-Options"] == "DENY"


def test_an_oversized_chunked_body_is_refused_while_it_arrives(client: TestClient) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(MAX_REQUEST_BYTES // 65536 + 2):
            yield b"a=" + b"x" * 65534

    response = client.post(
        "/login",
        content=chunks(),
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 413
    assert response.headers["X-Frame-Options"] == "DENY"


def test_an_upload_just_over_its_own_limit_still_gets_the_page_message(
    client: TestClient, logged_in: str
) -> None:
    response = client.post(
        "/allowlist/import",
        data={"csrf": logged_in},
        files={"file": ("list.txt", b"8.8.8.8\n" * (MAX_BYTES // 8 + 1), "text/plain")},
    )
    assert response.status_code == 400
    assert "larger than" in response.text


def test_a_declared_length_over_the_limit_is_refused_without_reading() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise AssertionError("the app must not run")

    async def receive() -> Message:
        raise AssertionError("no byte may be read")

    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/login",
        "headers": [(b"content-length", str(MAX_REQUEST_BYTES + 1).encode())],
    }
    asyncio.run(BodySizeLimitMiddleware(app)(scope, receive, send))
    assert sent[0]["status"] == 413
