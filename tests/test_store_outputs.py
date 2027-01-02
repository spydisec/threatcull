# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
import sqlite3
from datetime import datetime

import pytest

from threatcull.clock import ts
from threatcull.store.errors import AlreadyExistsError, NotFoundError
from threatcull.store.outputs import (
    DEFAULT_OUTPUTS,
    MAX_ENTRIES_LIMIT,
    OutputSpec,
    create_output,
    ensure_default_outputs,
    feed_token_hashes,
    get_output,
    list_outputs,
    record_published,
    rotate_token,
    set_feed_token_hash,
    set_max_entries,
    set_min_lists,
    update_output,
    verify_token,
)
from threatcull.store.token_hashes import is_token_hash


def test_default_outputs_are_created_once(conn: sqlite3.Connection) -> None:
    tokens = ensure_default_outputs(conn)
    assert set(tokens) == {spec.name for spec in DEFAULT_OUTPUTS}
    assert ensure_default_outputs(conn) == {}
    assert [o.name for o in list_outputs(conn)] == sorted(tokens)


def test_feed_tokens_are_stored_hashed_and_verified(conn: sqlite3.Connection) -> None:
    spec = OutputSpec("demo", "ip", frozenset({"malicious"}), "high", None, "plain")
    token = create_output(conn, spec)
    stored = conn.execute("SELECT feed_token_hash FROM outputs").fetchone()[0]
    assert token not in stored
    assert verify_token(conn, "demo", token)
    assert not verify_token(conn, "demo", "wrong")
    assert not verify_token(conn, "missing", token)


def test_rotate_token_invalidates_old_one(conn: sqlite3.Connection) -> None:
    old = create_output(conn, OutputSpec("demo", "ip", frozenset({"c2"}), "low", 10, "csv"))
    new = rotate_token(conn, "demo")
    assert verify_token(conn, "demo", new)
    assert not verify_token(conn, "demo", old)


def test_record_published(conn: sqlite3.Connection, now: datetime) -> None:
    create_output(conn, OutputSpec("demo", "domain", frozenset({"spam"}), "low", None, "rpz"))
    record_published(conn, "demo", 42, now=now, sources=["a"], groups={"a": "a"})
    spec = get_output(conn, "demo")
    assert (spec.last_count, spec.last_published_at, spec.format) == (42, ts(now), "rpz")
    assert (spec.last_sources, spec.last_groups) == (frozenset({"a"}), {"a": "a"})


def test_unknown_output(conn: sqlite3.Connection) -> None:
    with pytest.raises(NotFoundError):
        get_output(conn, "nope")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"name": "Bad Name"},
        {"kind": "ip", "format": "hosts"},
        {"kind": "ip", "format": "rpz"},
        {"categories": frozenset()},
        {"max_entries": 0},
    ],
)
def test_output_spec_validation(kwargs: dict[str, object]) -> None:
    base: dict[str, object] = {
        "name": "ok",
        "kind": "domain",
        "categories": frozenset({"spam"}),
        "min_tier": "low",
        "max_entries": None,
        "format": "plain",
    }
    with pytest.raises(ValueError, match="Output"):
        OutputSpec(**{**base, **kwargs})  # type: ignore[arg-type]


def test_create_output_with_a_given_hash_keeps_it(conn: sqlite3.Connection) -> None:
    digest = hashlib.sha256(b"raw-token").hexdigest()
    spec = OutputSpec("demo", "ip", frozenset({"c2"}), "low", None, "plain")
    assert create_output(conn, spec, token_hash=digest) is None
    assert verify_token(conn, "demo", "raw-token")
    assert feed_token_hashes(conn) == {"demo": digest}
    assert is_token_hash(digest)
    other = OutputSpec("other", "ip", frozenset({"c2"}), "low", None, "plain")
    with pytest.raises(ValueError, match="hex"):
        create_output(conn, other, token_hash="XYZ")  # noqa: S106


def test_set_feed_token_hash_replaces_and_validates(conn: sqlite3.Connection) -> None:
    token = create_output(conn, OutputSpec("demo", "ip", frozenset({"c2"}), "low", None, "plain"))
    assert token is not None
    digest = hashlib.sha256(b"new").hexdigest()
    set_feed_token_hash(conn, "demo", digest)
    assert verify_token(conn, "demo", "new")
    assert not verify_token(conn, "demo", token)
    with pytest.raises(ValueError, match="hex"):
        set_feed_token_hash(conn, "demo", "XYZ")
    with pytest.raises(NotFoundError):
        set_feed_token_hash(conn, "missing", digest)


def test_update_output_changes_definition_keeps_hash_resets_publish_state(
    conn: sqlite3.Connection, now: datetime
) -> None:
    token = create_output(conn, OutputSpec("demo", "ip", frozenset({"c2"}), "low", None, "plain"))
    assert token is not None
    record_published(conn, "demo", 7, now=now, sources=["a"], groups={"a": "a"})
    update_output(conn, OutputSpec("demo", "ip", frozenset({"malicious"}), "high", 5, "csv"))
    out = get_output(conn, "demo")
    assert (out.categories, out.min_tier, out.max_entries, out.format) == (
        frozenset({"malicious"}),
        "high",
        5,
        "csv",
    )
    # A new definition starts a new baseline: the old count must not guard it.
    assert (out.last_count, out.last_published_at, out.last_sources) == (None, None, None)
    assert out.last_groups is None
    assert verify_token(conn, "demo", token)
    with pytest.raises(NotFoundError):
        update_output(conn, OutputSpec("nope", "ip", frozenset({"c2"}), "low", None, "plain"))


def test_creating_an_output_with_a_taken_name_raises_already_exists(
    conn: sqlite3.Connection,
) -> None:
    spec = OutputSpec("demo", "ip", frozenset({"malicious"}), "high", None, "plain")
    create_output(conn, spec)
    with pytest.raises(AlreadyExistsError, match="an Output named 'demo' already exists"):
        create_output(conn, spec)


@pytest.mark.parametrize("min_lists", [0, 101])
def test_min_lists_outside_1_to_100_is_refused(min_lists: int) -> None:
    with pytest.raises(ValueError, match="Output min_lists must be 1 to 100"):
        OutputSpec(
            "demo", "ip", frozenset({"malicious"}), "high", None, "plain", min_lists=min_lists
        )


def test_set_min_lists_resets_the_grouping_only_when_the_value_changes(
    conn: sqlite3.Connection, now: datetime
) -> None:
    ensure_default_outputs(conn)
    record_published(conn, "ip-high", 42, now=now, sources=["a"], groups={"a": "a"})

    set_min_lists(conn, "ip-high", None)
    assert get_output(conn, "ip-high").last_groups == {"a": "a"}

    set_min_lists(conn, "ip-high", 5)
    changed = get_output(conn, "ip-high")
    assert (changed.min_lists, changed.last_groups) == (5, None)
    assert (changed.last_count, changed.last_sources) == (42, frozenset({"a"}))

    with pytest.raises(ValueError, match="1 to 100"):
        set_min_lists(conn, "ip-high", 101)
    with pytest.raises(NotFoundError):
        set_min_lists(conn, "nope", 5)


def test_set_max_entries_resets_the_grouping_only_when_the_value_changes(
    conn: sqlite3.Connection, now: datetime
) -> None:
    ensure_default_outputs(conn)
    record_published(conn, "ip-medium", 42, now=now, sources=["a"], groups={"a": "a"})

    set_max_entries(conn, "ip-medium", 25_000)
    assert get_output(conn, "ip-medium").last_groups == {"a": "a"}

    set_max_entries(conn, "ip-medium", 150_000)
    changed = get_output(conn, "ip-medium")
    assert (changed.max_entries, changed.last_groups) == (150_000, None)
    assert (changed.last_count, changed.last_sources) == (42, frozenset({"a"}))

    set_max_entries(conn, "ip-medium", None)
    assert get_output(conn, "ip-medium").max_entries is None

    for bad in (0, MAX_ENTRIES_LIMIT + 1):
        with pytest.raises(ValueError, match="max_entries"):
            set_max_entries(conn, "ip-medium", bad)
    with pytest.raises(NotFoundError):
        set_max_entries(conn, "nope", 5)


def test_an_overlong_name_is_refused_by_its_length_without_repeating_it() -> None:
    OutputSpec("a" * 63, "ip", frozenset({"malicious"}), "medium", 10, "plain")
    with pytest.raises(ValueError, match=r"^Output name has 64 characters, the limit is 63$"):
        OutputSpec("a" * 64, "ip", frozenset({"malicious"}), "medium", 10, "plain")


@pytest.mark.parametrize("name", ["Upper", "-dash", "with space", ""])
def test_a_wrong_name_says_what_is_allowed(name: str) -> None:
    with pytest.raises(ValueError, match="lowercase letters, digits and dashes, and start with"):
        OutputSpec(name, "ip", frozenset({"malicious"}), "medium", 10, "plain")
