# SPDX-License-Identifier: AGPL-3.0-only
"""The session module owns every session key; the CSRF module makes and compares tokens."""

from typing import Any

from starlette.requests import Request

from threatcull.web.csrf import csrf_tokens_match, new_csrf_token
from threatcull.web.session import (
    csrf_token,
    csrf_token_matches,
    end_session,
    flash,
    pop_flash,
    session_fingerprint,
    session_user,
    start_session,
)


def _request(session: dict[str, Any] | None = None) -> Request:
    return Request({"type": "http", "session": {} if session is None else session})


def test_start_session_keeps_the_cookie_key_names() -> None:
    # A signed-in user stays signed in across an upgrade only while these names hold.
    session: dict[str, Any] = {"flash": "old", "csrf": "old-token"}
    request = _request(session)
    start_session(request, "admin", "fp")
    assert set(session) == {"user", "pwfp", "csrf"}
    assert session["user"] == "admin"
    assert session["pwfp"] == "fp"
    assert session["csrf"] not in ("", "old-token")
    assert session_user(request) == "admin"
    assert session_fingerprint(request) == "fp"


def test_end_session_forgets_everything() -> None:
    session: dict[str, Any] = {"user": "admin", "pwfp": "fp", "csrf": "t", "flash": "x"}
    request = _request(session)
    end_session(request)
    assert session == {}
    assert session_user(request) is None
    assert session_fingerprint(request) is None


def test_session_values_of_the_wrong_type_count_as_missing() -> None:
    request = _request({"user": 1, "pwfp": ["fp"], "flash": 3})
    assert session_user(request) is None
    assert session_fingerprint(request) is None
    assert pop_flash(request) is None


def test_csrf_token_is_created_once_and_reused() -> None:
    session: dict[str, Any] = {}
    request = _request(session)
    token = csrf_token(request)
    assert token
    assert session["csrf"] == token
    assert csrf_token(request) == token


def test_csrf_token_replaces_an_empty_or_malformed_one() -> None:
    for stored in ("", 42):
        session: dict[str, Any] = {"csrf": stored}
        token = csrf_token(_request(session))
        assert isinstance(token, str)
        assert token
        assert session["csrf"] == token


def test_csrf_token_matches_only_the_session_token() -> None:
    request = _request({"csrf": "expected"})
    assert csrf_token_matches(request, "expected")
    assert not csrf_token_matches(request, "other")
    assert not csrf_token_matches(request, None)
    assert not csrf_token_matches(request, "")


def test_csrf_token_matches_nothing_without_a_session_token() -> None:
    session: dict[str, Any] = {}
    assert not csrf_token_matches(_request(session), "anything")
    assert not csrf_token_matches(_request({"csrf": 7}), "7")
    assert session == {}  # checking never creates a token


def test_flash_shows_once() -> None:
    session: dict[str, Any] = {}
    request = _request(session)
    assert pop_flash(request) is None
    flash(request, "Saved.")
    assert session == {"flash": "Saved."}
    assert pop_flash(request) == "Saved."
    assert pop_flash(request) is None


def test_new_csrf_token_is_random_and_url_safe() -> None:
    first, second = new_csrf_token(), new_csrf_token()
    assert first != second
    assert len(first) >= 32
    assert all(c.isalnum() or c in "-_" for c in first)


def test_csrf_tokens_match_refuses_empty_or_missing_tokens() -> None:
    assert csrf_tokens_match("abc", "abc")
    assert not csrf_tokens_match("abc", "abd")
    assert not csrf_tokens_match(None, "abc")
    assert not csrf_tokens_match("", "")
    assert not csrf_tokens_match("abc", None)
