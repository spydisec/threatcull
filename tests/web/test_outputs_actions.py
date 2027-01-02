# SPDX-License-Identifier: AGPL-3.0-only
"""Rotating Feed Tokens and creating Outputs from the Outputs page and API."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Sequence
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from tests.factories import apply_listing, make_entry
from threatcull.clock import utcnow
from threatcull.compiling import compile_outputs
from threatcull.indicators import Indicator
from threatcull.store.db import open_database
from threatcull.store.errors import NotFoundError
from threatcull.store.outputs import (
    OutputSpec,
    create_output,
    feed_token_hashes,
    get_output,
    verify_token,
)
from threatcull.store.source_pairs import load_groups
from threatcull.store.sources import sync_catalog

SPEC = OutputSpec("ip-high", "ip", frozenset({"malicious"}), "high", None, "plain")

MAX_ENTRIES_ERROR = (
    "Max entries must be 1 or more, with at most 18 digits. Leave it empty for no cap."
)
_QUERY_TOKEN = re.compile(r"/o/ip-high\?token=([A-Za-z0-9_-]+)")


def _seed(tmp_path: Path) -> str:
    conn = open_database(tmp_path)
    try:
        return create_output(conn, SPEC)
    finally:
        conn.close()


# --- Rotate --------------------------------------------------------------------


def test_rotate_shows_the_new_token_once_and_invalidates_the_old_one(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    old_token = _seed(tmp_path)

    response = client.post(
        f"/outputs/{SPEC.name}/rotate",
        data={"csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    match = _QUERY_TOKEN.search(response.text)
    assert match is not None, response.text
    new_token = match.group(1)
    assert new_token != old_token
    assert f"/o/{SPEC.name}/{new_token}" in response.text
    assert "stopped working" in response.text

    still_old = client.get(f"/o/{SPEC.name}", params={"token": old_token})
    assert still_old.status_code == 404

    now_works = client.get(f"/o/{SPEC.name}", params={"token": new_token})
    # Never published, so 404 - but a *different* 404 path than "wrong token"
    # would be, i.e. verify_token accepts it: check via the store directly.
    assert now_works.status_code == 404  # unpublished, not a token problem
    conn = open_database(tmp_path)
    try:
        assert verify_token(conn, SPEC.name, new_token)
        assert not verify_token(conn, SPEC.name, old_token)
    finally:
        conn.close()


def test_rotate_unknown_output_is_404(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/outputs/does-not-exist/rotate",
        data={"csrf": logged_in, "confirm": "true"},
        follow_redirects=False,
    )
    assert response.status_code == 404


def test_rotate_without_csrf_is_refused_and_does_not_rotate(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    old_token = _seed(tmp_path)
    response = client.post(f"/outputs/{SPEC.name}/rotate", data={}, follow_redirects=False)
    assert response.status_code == 403
    conn = open_database(tmp_path)
    try:
        assert verify_token(conn, SPEC.name, old_token)
    finally:
        conn.close()


# --- Create ----------------------------------------------------------------------


def test_create_output_shows_the_token_once(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": "my-output",
            "kind": "ip",
            "categories": ["malicious", "c2"],
            "min_tier": "medium",
            "max_entries": "",
            "format": "plain",
        },
        follow_redirects=False,
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "my-output" in response.text
    match = re.search(r"/o/my-output\?token=([A-Za-z0-9_-]+)", response.text)
    assert match is not None, response.text


def test_create_output_with_a_hosts_format_on_an_ip_output_is_400(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": "bad-output",
            "kind": "ip",
            "categories": ["malicious"],
            "min_tier": "high",
            "max_entries": "",
            "format": "hosts",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "only suits domain Outputs" in response.text
    conn = open_database(tmp_path)
    try:
        rows = conn.execute("SELECT name FROM outputs").fetchall()
    finally:
        conn.close()
    assert rows == []


def test_create_output_with_non_numeric_max_entries_is_an_inline_400_not_422(
    client: TestClient, logged_in: str
) -> None:
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": "cap-output",
            "kind": "ip",
            "categories": ["malicious"],
            "min_tier": "high",
            "max_entries": "not-a-number",
            "format": "plain",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("text/html")


def test_create_output_with_no_categories_is_400(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": "no-cat-output",
            "kind": "ip",
            "min_tier": "high",
            "max_entries": "",
            "format": "plain",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400


def test_create_output_duplicate_name_is_400(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": SPEC.name,
            "kind": "ip",
            "categories": ["malicious"],
            "min_tier": "high",
            "max_entries": "",
            "format": "plain",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    assert "already exists" in response.text


def test_create_output_without_csrf_is_refused(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/outputs",
        data={
            "name": "no-csrf-output",
            "kind": "ip",
            "categories": ["malicious"],
            "min_tier": "high",
            "max_entries": "",
            "format": "plain",
        },
        follow_redirects=False,
    )
    assert response.status_code == 403


# --- API mirror: rotate only -----------------------------------------------------


def test_api_rotate_requires_csrf_header(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    old_token = _seed(tmp_path)
    refused = client.post(f"/api/v1/outputs/{SPEC.name}/rotate")
    assert refused.status_code == 403

    response = client.post(
        f"/api/v1/outputs/{SPEC.name}/rotate", headers={"X-CSRF-Token": logged_in}
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["name"] == SPEC.name
    assert body["token"] != old_token

    conn = open_database(tmp_path)
    try:
        assert verify_token(conn, SPEC.name, body["token"])
        assert not verify_token(conn, SPEC.name, old_token)
    finally:
        conn.close()


def test_api_rotate_unknown_output_is_404(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/api/v1/outputs/does-not-exist/rotate", headers={"X-CSRF-Token": logged_in}
    )
    assert response.status_code == 404


def test_rotate_page_says_copy_it_now(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    _seed(tmp_path)
    response = client.post(
        f"/outputs/{SPEC.name}/rotate", data={"csrf": logged_in, "confirm": "true"}
    )
    assert "Copy it now:" in response.text


def test_create_page_says_copy_it_now(client: TestClient, logged_in: str) -> None:
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": "my-output",
            "kind": "ip",
            "categories": ["malicious"],
            "min_tier": "medium",
            "max_entries": "",
            "format": "plain",
        },
    )
    assert response.status_code == 200
    assert "Copy it now:" in response.text


# --- UI audit: the create form, rotate confirm and the table ---------------------


def _create(client: TestClient, csrf: str, **fields: object) -> str:
    data: dict[str, object] = {
        "csrf": csrf,
        "name": "dom-ads-adguard",
        "kind": "domain",
        "categories": ["phishing"],
        "min_tier": "medium",
        "max_entries": "",
        "format": "hosts",
    }
    data.update(fields)
    response = client.post("/outputs", data=data, follow_redirects=False)
    return str(response.text)


def test_create_error_keeps_what_was_entered(client: TestClient, logged_in: str) -> None:
    page = _create(client, logged_in, max_entries="abc")
    assert "Max entries must be a whole number." in page
    assert 'value="dom-ads-adguard"' in page
    assert '<option value="domain" selected>' in page
    assert '<option value="hosts" selected>' in page
    assert '<option value="medium" selected>' in page
    assert 'value="abc"' in page
    assert 'value="phishing" checked' in page
    assert 'aria-invalid="true"' in page
    assert 'aria-describedby="create-output-error"' in page
    assert 'id="create-output-error" role="alert"' in page


@pytest.mark.parametrize(
    ("fields", "message"),
    [
        ({"categories": []}, "Tick at least one category."),
        ({"max_entries": "0"}, MAX_ENTRIES_ERROR),
        ({"max_entries": "-5"}, MAX_ENTRIES_ERROR),
        ({"max_entries": "9" * 19}, MAX_ENTRIES_ERROR),
        ({"name": ""}, "Enter a name."),
    ],
)
def test_create_errors_use_plain_words(
    client: TestClient, logged_in: str, fields: dict[str, object], message: str
) -> None:
    page = _create(client, logged_in, **fields)
    assert message in page
    assert "Input should" not in page
    assert "Tuple should" not in page
    assert "max_entries:" not in page


MIN_LISTS_ERROR = (
    "At least N lists must be a whole number from 1 to 100. Leave it empty for no minimum."
)


def _stored(tmp_path: Path, name: str) -> OutputSpec:
    conn = open_database(tmp_path)
    try:
        return get_output(conn, name)
    finally:
        conn.close()


def test_create_output_with_a_minimum_number_of_lists(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    page = _create(client, logged_in, min_lists="5")
    assert _stored(tmp_path, "dom-ads-adguard").min_lists == 5
    assert '<td data-label="Min Tier">medium, 5+ lists' in page

    page = _create(client, logged_in, name="no-minimum", min_lists="  ")
    assert _stored(tmp_path, "no-minimum").min_lists is None
    assert '<td data-label="Min Tier">medium</td>' in page


@pytest.mark.parametrize("value", ["0", "101", "abc"])
def test_create_refuses_a_bad_minimum_and_keeps_the_form(
    client: TestClient, logged_in: str, tmp_path: Path, value: str
) -> None:
    response = client.post(
        "/outputs",
        data={
            "csrf": logged_in,
            "name": "strict",
            "kind": "domain",
            "categories": ["phishing"],
            "min_tier": "medium",
            "format": "hosts",
            "min_lists": value,
        },
    )
    assert response.status_code == 400
    assert MIN_LISTS_ERROR in response.text
    assert 'value="strict"' in response.text
    field = re.search(r'<input[^>]* name="min_lists"[^>]*autofocus>', response.text)
    assert field is not None
    assert f'value="{value}"' in field.group(0)
    with pytest.raises(NotFoundError):
        _stored(tmp_path, "strict")


def test_create_form_marks_the_domain_only_formats(client: TestClient, logged_in: str) -> None:
    page = client.get("/outputs?create=1").text
    assert ">hosts (domain only)</option>" in page
    assert ">plain</option>" in page


def test_rotate_needs_the_confirm_box(client: TestClient, logged_in: str, tmp_path: Path) -> None:
    old_token = _seed(tmp_path)
    response = client.post(f"/outputs/{SPEC.name}/rotate", data={"csrf": logged_in})
    assert response.status_code == 400
    assert "Tick Confirm to rotate the token for ip-high" in response.text
    conn = open_database(tmp_path)
    try:
        assert verify_token(conn, SPEC.name, old_token)
    finally:
        conn.close()


def test_outputs_table_shows_each_outputs_categories(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    conn = open_database(tmp_path)
    try:
        create_output(
            conn,
            OutputSpec("dom-mix", "domain", frozenset({"phishing", "c2"}), "low", None, "plain"),
        )
    finally:
        conn.close()
    page = client.get("/outputs").text
    assert "domain · plain · c2, phishing" in page


def test_new_output_reveal_says_the_url_answers_404_until_a_compile(
    client: TestClient, logged_in: str
) -> None:
    page = _create(client, logged_in, format="plain")
    reveal = page.split('class="card reveal"')[1].split("</section>")[0]
    assert "answers 404 until the next Compile" in reveal
    assert 'href="/runs"' in reveal


def test_reveal_drops_the_post_from_history(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.post(
        f"/outputs/{SPEC.name}/rotate", data={"csrf": logged_in, "confirm": "true"}
    )
    assert 'data-replace-url="/outputs"' in response.text


# --- Change the minimum of an existing Output --------------------------------------


def _seed_lists(tmp_path: Path, fresh: Sequence[str], stale: Sequence[str] = ()) -> None:
    """Enable exactly these IP blocklists, each naming the same 10 addresses."""
    ips = {Indicator(f"45.9.20.{i}", "ip") for i in range(1, 11)}
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                make_entry(id=name, url=f"https://{name}.example/1", default_enabled=True)
                for name in (*fresh, *stale)
            ],
        )
        for name in fresh:
            apply_listing(conn, name, ips, now=utcnow())
        for name in stale:
            apply_listing(conn, name, ips, now=utcnow() - timedelta(days=20))
    finally:
        conn.close()


def _set_minimum(client: TestClient, csrf: str, value: str, name: str = SPEC.name) -> Response:
    response: Response = client.post(
        f"/outputs/{name}/min-lists", data={"csrf": csrf, "min_lists": value}
    )
    return response


def test_changing_the_minimum_keeps_the_feed_until_the_next_compile(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    token = _seed(tmp_path)
    _seed_lists(tmp_path, ["a", "b", "c"])
    out_dir = tmp_path / "outputs"
    conn = open_database(tmp_path)
    try:
        assert compile_outputs(conn, out_dir, now=utcnow()).counts == {SPEC.name: 10}
        hashes = feed_token_hashes(conn)
        published = (out_dir / "ip-high.txt").read_bytes()

        response = _set_minimum(client, logged_in, "5")
        assert response.status_code == 200
        assert "Saved. It applies from the next Compile." in response.text
        assert "high, 5+ lists" in response.text

        assert get_output(conn, SPEC.name).min_lists == 5
        assert feed_token_hashes(conn) == hashes
        assert (out_dir / "ip-high.txt").read_bytes() == published
        feed = client.get(f"/o/{SPEC.name}", params={"token": token})
        assert feed.content == published

        report = compile_outputs(conn, out_dir, now=utcnow())
        assert (report.status, report.counts) == ("ok", {SPEC.name: 0})

        assert _set_minimum(client, logged_in, " ").status_code == 200
        assert get_output(conn, SPEC.name).min_lists is None
    finally:
        conn.close()


@pytest.mark.parametrize("value", ["0", "101", "abc"])
def test_a_bad_minimum_is_an_inline_400_and_changes_nothing(
    client: TestClient, logged_in: str, tmp_path: Path, value: str
) -> None:
    _seed(tmp_path)
    assert _set_minimum(client, logged_in, "4").status_code == 200
    response = _set_minimum(client, logged_in, value)
    assert response.status_code == 400
    assert MIN_LISTS_ERROR in response.text
    assert _stored(tmp_path, SPEC.name).min_lists == 4


@pytest.mark.parametrize("value", ["5", "abc"])
def test_changing_the_minimum_of_an_unknown_output_is_404(
    client: TestClient, logged_in: str, value: str
) -> None:
    assert _set_minimum(client, logged_in, value, name="does-not-exist").status_code == 404


def test_changing_the_minimum_without_csrf_is_refused(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    response = client.post(f"/outputs/{SPEC.name}/min-lists", data={"min_lists": "5"})
    assert response.status_code == 403
    assert _stored(tmp_path, SPEC.name).min_lists is None


# --- Change the cap of an existing Output ------------------------------------------


def _set_cap(client: TestClient, csrf: str, value: str, name: str = SPEC.name) -> Response:
    response: Response = client.post(
        f"/outputs/{name}/max-entries", data={"csrf": csrf, "max_entries": value}
    )
    return response


def test_a_lower_cap_applies_from_the_next_compile_without_blocking_it(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    token = _seed(tmp_path)
    _seed_lists(tmp_path, ["a", "b", "c"])
    out_dir = tmp_path / "outputs"
    conn = open_database(tmp_path)
    try:
        assert compile_outputs(conn, out_dir, now=utcnow()).counts == {SPEC.name: 10}
        published = (out_dir / "ip-high.txt").read_bytes()

        response = _set_cap(client, logged_in, "2")
        assert response.status_code == 200
        assert "Saved. It applies from the next Compile." in response.text
        assert get_output(conn, SPEC.name).max_entries == 2
        assert client.get(f"/o/{SPEC.name}", params={"token": token}).content == published

        report = compile_outputs(conn, out_dir, now=utcnow())
        assert (report.status, report.counts) == ("ok", {SPEC.name: 2})

        assert _set_cap(client, logged_in, " ").status_code == 200
        assert get_output(conn, SPEC.name).max_entries is None
    finally:
        conn.close()


@pytest.mark.parametrize("value", ["0", "-5", "abc", "1" * 19, "9" * 30])
def test_a_bad_cap_is_an_inline_400_and_changes_nothing(
    client: TestClient, logged_in: str, tmp_path: Path, value: str
) -> None:
    _seed(tmp_path)
    assert _set_cap(client, logged_in, "4").status_code == 200
    response = _set_cap(client, logged_in, value)
    assert response.status_code == 400
    assert "Max entries must be a whole number, 1 or more" in response.text
    field = re.search(r'<input[^>]* name="max_entries"[^>]*autofocus>', response.text)
    assert field
    assert 'aria-invalid="true"' in field[0]
    assert _stored(tmp_path, SPEC.name).max_entries == 4


@pytest.mark.parametrize("value", ["5", "abc"])
def test_changing_the_cap_of_an_unknown_output_is_404(
    client: TestClient, logged_in: str, value: str
) -> None:
    assert _set_cap(client, logged_in, value, name="does-not-exist").status_code == 404


def test_changing_the_cap_without_csrf_is_refused(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    before = _stored(tmp_path, SPEC.name).max_entries
    response = client.post(f"/outputs/{SPEC.name}/max-entries", data={"max_entries": "5"})
    assert response.status_code == 403
    assert _stored(tmp_path, SPEC.name).max_entries == before


def test_a_feed_without_comments_is_only_addresses(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed_lists(tmp_path, ["a", "b", "c"])
    conn = open_database(tmp_path)
    try:
        spec = replace(SPEC, name="firewall", format="plain-no-comments")
        token = create_output(conn, spec)
        compile_outputs(conn, tmp_path / "outputs", now=utcnow())
    finally:
        conn.close()
    feed = client.get(f"/o/firewall/{token}")
    assert feed.headers["content-type"] == "text/plain; charset=utf-8"
    assert sorted(feed.text.splitlines()) == sorted(f"45.9.20.{i}" for i in range(1, 11))
    assert feed.text.endswith("\n")


UNREACHABLE = "Needs 3 lists; you have 2 that count, so the next Compile leaves this Output empty."


def test_the_page_says_when_too_few_lists_count(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    _seed_lists(tmp_path, ["a", "b"])
    assert UNREACHABLE in client.get("/outputs").text

    _seed_lists(tmp_path, ["a", "b"], stale=["c"])
    assert UNREACHABLE in client.get("/outputs").text

    _seed_lists(tmp_path, ["a", "b", "c"])
    page = client.get("/outputs").text
    assert "that count, so the next Compile leaves this Output empty" not in page

    conn = open_database(tmp_path)
    try:
        conn.execute("INSERT INTO source_pairs VALUES ('a', 'b', 'one', 0.95)")
    finally:
        conn.close()
    assert UNREACHABLE in client.get("/outputs").text


def test_the_page_survives_a_source_changing_role_while_it_loads(
    client: TestClient, logged_in: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed(tmp_path)
    _seed_lists(tmp_path, ["a", "b"])

    def change_then_load(reader: sqlite3.Connection) -> dict[str, str]:
        conn = open_database(tmp_path)
        try:
            conn.execute("UPDATE sources SET role = 'allowlist' WHERE id = 'a'")
        finally:
            conn.close()
        return load_groups(reader)

    monkeypatch.setattr("threatcull.web.routes.outputs.load_groups", change_then_load)
    response = client.get("/outputs")
    assert response.status_code == 200
    assert UNREACHABLE in response.text


def test_a_list_that_never_fetched_does_not_count(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    _seed_lists(tmp_path, ["a", "b"])
    conn = open_database(tmp_path)
    try:
        sync_catalog(
            conn,
            [
                make_entry(id=name, url=f"https://{name}.example/1", default_enabled=True)
                for name in ("a", "b", "c")
            ],
        )
        report = compile_outputs(conn, tmp_path / "outputs", now=utcnow())
        assert report.counts == {SPEC.name: 0}
    finally:
        conn.close()
    assert UNREACHABLE in client.get("/outputs").text


def test_the_notice_covers_the_minimum_and_a_single_list(
    client: TestClient, logged_in: str, tmp_path: Path
) -> None:
    _seed(tmp_path)
    _seed_lists(tmp_path, ["a", "b", "c"])
    _set_minimum(client, logged_in, "5")
    page = client.get("/outputs").text
    assert (
        "Needs 5 lists; you have 3 that count, so the next Compile leaves this Output empty."
        in page
    )

    page = _create(client, logged_in, min_tier="low", format="plain")
    assert (
        "Needs 1 list; you have 0 that count, so the next Compile leaves this Output empty." in page
    )
