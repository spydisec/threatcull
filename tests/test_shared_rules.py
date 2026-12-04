# SPDX-License-Identifier: AGPL-3.0-only
"""Rules the CLI and the web UI share: each has one owner, tested here."""

import sqlite3
from datetime import datetime

import pytest

from threatcull.lookup import LookupResult, Verdict
from threatcull.store.allowlist import AllowlistEntry
from threatcull.store.api_tokens import create_api_token, list_api_tokens, revoke_api_token
from threatcull.store.errors import NotFoundError, NotOwnerError
from threatcull.store.sources import add_custom_source, custom_category, is_custom_id
from threatcull.store.users import create_user

PASSWORD = "correct horse battery"  # noqa: S105 - test-only credential


@pytest.mark.parametrize(
    ("source_id", "expected"),
    [
        ("custom-my-feed", True),
        ("custom-a", True),
        ("custom-" + "a" * 55, True),
        ("custom-" + "a" * 56, False),
        ("custom--feed", False),
        ("custom-My-Feed", False),
        ("my-feed", False),
        ("", False),
    ],
)
def test_is_custom_id_matches_what_add_custom_source_accepts(
    conn: sqlite3.Connection, source_id: str, expected: bool
) -> None:
    assert is_custom_id(source_id) is expected
    try:
        add_custom_source(
            conn,
            source_id=source_id,
            name="Feed",
            url="https://example.com/list.txt",
            fmt="plain",
            kind="ip",
            category="malicious",
        )
    except ValueError:
        accepted = False
    else:
        accepted = True
    assert accepted is expected


def test_custom_category_keeps_a_blocklist_category() -> None:
    assert custom_category("blocklist", "phishing") == "phishing"


def test_custom_category_files_an_allowlist_source_as_infrastructure() -> None:
    assert custom_category("allowlist", "phishing") == "infrastructure"


@pytest.fixture
def users(conn: sqlite3.Connection, now: datetime) -> None:
    create_user(conn, "admin", PASSWORD, now=now)
    create_user(conn, "alice", PASSWORD, now=now)


@pytest.mark.usefixtures("users")
def test_revoke_with_owner_deletes_the_owners_token(
    conn: sqlite3.Connection, now: datetime
) -> None:
    create_api_token(conn, "script", "admin", now=now)
    revoke_api_token(conn, "script", owner="admin")
    assert list_api_tokens(conn) == []


@pytest.mark.usefixtures("users")
def test_revoke_with_owner_refuses_another_users_token(
    conn: sqlite3.Connection, now: datetime
) -> None:
    create_api_token(conn, "script", "alice", now=now)
    with pytest.raises(NotOwnerError) as caught:
        revoke_api_token(conn, "script", owner="admin")
    assert caught.value.owner == "alice"
    assert [token.name for token in list_api_tokens(conn)] == ["script"]


@pytest.mark.usefixtures("users")
def test_revoke_with_owner_reports_an_unknown_name(conn: sqlite3.Connection) -> None:
    with pytest.raises(NotFoundError):
        revoke_api_token(conn, "nope", owner="admin")


@pytest.mark.usefixtures("users")
def test_revoke_without_owner_deletes_any_users_token(
    conn: sqlite3.Connection, now: datetime
) -> None:
    create_api_token(conn, "script", "alice", now=now)
    revoke_api_token(conn, "script")
    assert list_api_tokens(conn) == []


HOME = AllowlistEntry("45.9.20.0/24", "cidr", "office", "mine", mine=True)


def _result(**changes: object) -> LookupResult:
    fields: dict[str, object] = {
        "value": "45.9.20.1",
        "kind": "ip",
        "sightings": (),
        "score": 0,
        "tier": None,
        "allowlisted_by": None,
        "eligible_outputs": (),
    }
    fields.update(changes)
    return LookupResult(**fields)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("changes", "verdict"),
    [
        ({"allowlisted_by": HOME, "score": 3, "tier": "high"}, "allowlisted"),
        ({"score": 3, "tier": "high", "eligible_outputs": ("ip-high",)}, "published"),
        ({"kind": "cidr", "value": "45.9.20.0/24", "score": 2, "tier": "medium"}, "range"),
        ({"score": 1, "tier": "low"}, "listed"),
        ({}, "not_listed"),
    ],
)
def test_lookup_verdict(changes: dict[str, object], verdict: Verdict) -> None:
    assert _result(**changes).verdict == verdict


def test_score_text_names_the_tier_or_says_not_listed() -> None:
    assert _result(score=3, tier="high").score_text == "score 3 (high)"
    assert _result().score_text == "score 0 (not listed)"


def test_allowlist_text_names_the_matching_entry() -> None:
    assert _result(allowlisted_by=HOME).allowlist_text == "allowlisted by 45.9.20.0/24: office"
    assert _result().allowlist_text == "not allowlisted"
