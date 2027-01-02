# SPDX-License-Identifier: AGPL-3.0-only
"""Output definitions and their Feed Tokens."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import overload

from threatcull.clock import ts
from threatcull.indicators import IndicatorKind, SourceKind
from threatcull.outputs.formats import FORMATS, OutputFormat
from threatcull.store.errors import AlreadyExistsError, NotFoundError
from threatcull.store.token_hashes import hash_token, is_token_hash
from threatcull.tiers import Tier

# Indicator kinds each Output kind publishes. Blocklisted CIDR ranges are left out:
# one listed /16 would block 65,536 addresses, most of them innocent. Allowlist
# ranges still apply to every address inside them.
OUTPUT_INDICATOR_KINDS: dict[str, tuple[IndicatorKind, ...]] = {
    "ip": ("ip",),
    "domain": ("domain",),
}
# Public so callers that must validate a name before it becomes an OutputSpec
# (e.g. the web layer's /o/{name} route, before it ever touches the
# database) can reuse this exact pattern instead of duplicating it.
NAME_LENGTH = 63
NAME_PATTERN = re.compile(rf"^[a-z0-9][a-z0-9-]{{0,{NAME_LENGTH - 1}}}$")
_IP_CATEGORIES = frozenset({"malicious", "c2", "scanner"})
MAX_MIN_LISTS = 100
MAX_ENTRIES_LIMIT = 10**18 - 1  # 18 digits: SQLite stores whole numbers up to 19


@dataclass(frozen=True, slots=True)
class OutputSpec:
    name: str
    kind: SourceKind
    categories: frozenset[str]
    min_tier: Tier
    max_entries: int | None
    format: OutputFormat
    last_count: int | None = None
    last_published_at: str | None = None
    # Sources that could feed this Output when it was last published (the Shrink
    # Guard's baseline); None if it was published before this was recorded.
    last_sources: frozenset[str] | None = None
    # How the Sources that affect this Output's scores were grouped at that publish: Source
    # id to group label. None if it was published before this was recorded.
    last_groups: Mapping[str, str] | None = None
    # The lowest Confidence Score this Output takes, on top of ``min_tier``; None for no minimum.
    min_lists: int | None = None

    def __post_init__(self) -> None:
        if not NAME_PATTERN.fullmatch(self.name):
            if len(self.name) > NAME_LENGTH:  # too long to repeat in the message
                raise ValueError(
                    f"Output name has {len(self.name)} characters, the limit is {NAME_LENGTH}"
                )
            raise ValueError(
                f"Output name {self.name!r} must be lowercase letters, digits and dashes, "
                "and start with a letter or digit"
            )
        if self.kind == "ip" and FORMATS[self.format].domain_only:
            raise ValueError(f"Output format {self.format} only suits domain Outputs")
        if not self.categories:
            raise ValueError("an Output needs at least one category")
        if self.max_entries is not None and self.max_entries < 1:
            raise ValueError("Output max_entries must be positive")
        if self.max_entries is not None and self.max_entries > MAX_ENTRIES_LIMIT:
            raise ValueError("Output max_entries must have at most 18 digits")
        if self.min_lists is not None and not 1 <= self.min_lists <= MAX_MIN_LISTS:
            raise ValueError(f"Output min_lists must be 1 to {MAX_MIN_LISTS}")


DEFAULT_OUTPUTS: tuple[OutputSpec, ...] = (
    OutputSpec("ip-high", "ip", _IP_CATEGORIES, "high", None, "plain"),
    OutputSpec("ip-medium", "ip", _IP_CATEGORIES, "medium", 25_000, "plain"),
    OutputSpec(
        "domains-malicious",
        "domain",
        frozenset({"malicious", "c2", "phishing"}),
        "low",
        None,
        "plain",
    ),
    OutputSpec("domains-spam", "domain", frozenset({"spam"}), "low", None, "plain"),
    OutputSpec("domains-ads", "domain", frozenset({"ads_tracking"}), "low", None, "plain"),
)


def _insert_output(conn: sqlite3.Connection, spec: OutputSpec, token_hash: str) -> None:
    if conn.execute("SELECT 1 FROM outputs WHERE name = ?", (spec.name,)).fetchone():
        raise AlreadyExistsError(f"an Output named {spec.name!r} already exists")
    conn.execute(
        """
        INSERT INTO outputs
            (name, kind, categories, min_tier, max_entries, min_lists, format, feed_token_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            spec.name,
            spec.kind,
            json.dumps(sorted(spec.categories)),
            spec.min_tier,
            spec.max_entries,
            spec.min_lists,
            spec.format,
            token_hash,
        ),
    )


def _create_with_new_token(conn: sqlite3.Connection, spec: OutputSpec) -> str:
    token = secrets.token_urlsafe(24)
    _insert_output(conn, spec, hash_token(token))
    return token


@overload
def create_output(conn: sqlite3.Connection, spec: OutputSpec) -> str: ...
@overload
def create_output(
    conn: sqlite3.Connection, spec: OutputSpec, *, token_hash: str | None
) -> str | None: ...
def create_output(
    conn: sqlite3.Connection, spec: OutputSpec, *, token_hash: str | None = None
) -> str | None:
    """Store ``spec``; return its new Feed Token (only its hash is kept).

    With ``token_hash`` the hash is stored as given and no token is returned.
    """
    if token_hash is None:
        return _create_with_new_token(conn, spec)
    if not is_token_hash(token_hash):
        raise ValueError("a Feed Token hash must be 64 lowercase hex characters")
    _insert_output(conn, spec, token_hash)
    return None


def ensure_default_outputs(conn: sqlite3.Connection) -> dict[str, str]:
    existing = {row["name"] for row in conn.execute("SELECT name FROM outputs")}
    return {
        spec.name: _create_with_new_token(conn, spec)
        for spec in DEFAULT_OUTPUTS
        if spec.name not in existing
    }


def _to_spec(row: sqlite3.Row) -> OutputSpec:
    return OutputSpec(
        name=row["name"],
        kind=row["kind"],
        categories=frozenset(json.loads(row["categories"])),
        min_tier=row["min_tier"],
        max_entries=row["max_entries"],
        format=row["format"],
        last_count=row["last_count"],
        last_published_at=row["last_published_at"],
        last_sources=(
            frozenset(json.loads(row["last_sources"])) if row["last_sources"] is not None else None
        ),
        last_groups=json.loads(row["last_groups"]) if row["last_groups"] is not None else None,
        min_lists=row["min_lists"],
    )


def list_outputs(conn: sqlite3.Connection) -> list[OutputSpec]:
    return [_to_spec(row) for row in conn.execute("SELECT * FROM outputs ORDER BY name")]


def get_output(conn: sqlite3.Connection, name: str) -> OutputSpec:
    row = conn.execute("SELECT * FROM outputs WHERE name = ?", (name,)).fetchone()
    if row is None:
        raise NotFoundError(f"no Output named {name!r}")
    return _to_spec(row)


def rotate_token(conn: sqlite3.Connection, name: str) -> str:
    get_output(conn, name)
    token = secrets.token_urlsafe(24)
    conn.execute("UPDATE outputs SET feed_token_hash = ? WHERE name = ?", (hash_token(token), name))
    return token


def feed_token_hashes(conn: sqlite3.Connection) -> dict[str, str]:
    """Output name to stored Feed Token hash."""
    rows = conn.execute("SELECT name, feed_token_hash FROM outputs ORDER BY name")
    return {row["name"]: row["feed_token_hash"] for row in rows}


def set_feed_token_hash(conn: sqlite3.Connection, name: str, token_hash: str) -> None:
    if not is_token_hash(token_hash):
        raise ValueError("a Feed Token hash must be 64 lowercase hex characters")
    get_output(conn, name)
    conn.execute("UPDATE outputs SET feed_token_hash = ? WHERE name = ?", (token_hash, name))


def update_output(conn: sqlite3.Connection, spec: OutputSpec) -> None:
    """Replace the definition of the named Output; its Feed Token hash stays.

    The publish fields are cleared: a new definition starts a new baseline, so the old
    count can't feed the shrink guard for a different list. The caller removes the old
    published file so the feed doesn't serve it under the new definition.
    """
    get_output(conn, spec.name)
    conn.execute(
        "UPDATE outputs SET kind = ?, categories = ?, min_tier = ?, max_entries = ?, "
        "min_lists = ?, format = ?, "
        "last_count = NULL, last_published_at = NULL, last_sources = NULL, last_groups = NULL "
        "WHERE name = ?",
        (
            spec.kind,
            json.dumps(sorted(spec.categories)),
            spec.min_tier,
            spec.max_entries,
            spec.min_lists,
            spec.format,
            spec.name,
        ),
    )


def set_min_lists(conn: sqlite3.Connection, name: str, min_lists: int | None) -> None:
    """Change the named Output's minimum number of lists; None removes it.

    The feed keeps its last file until the next Compile. A changed value clears
    ``last_groups``, so that Compile skips the shrink check for this Output once.
    """
    current = get_output(conn, name)
    if min_lists == current.min_lists:
        return
    changed = replace(current, min_lists=min_lists)  # OutputSpec checks the range
    conn.execute(
        "UPDATE outputs SET min_lists = ?, last_groups = NULL WHERE name = ?",
        (changed.min_lists, name),
    )


def set_max_entries(conn: sqlite3.Connection, name: str, max_entries: int | None) -> None:
    """Change the named Output's cap; None removes it.

    Like ``set_min_lists``, it applies from the next Compile, which skips the shrink check
    for this Output once when the value changed.
    """
    current = get_output(conn, name)
    if max_entries == current.max_entries:
        return
    changed = replace(current, max_entries=max_entries)  # OutputSpec checks the range
    conn.execute(
        "UPDATE outputs SET max_entries = ?, last_groups = NULL WHERE name = ?",
        (changed.max_entries, name),
    )


def verify_token(conn: sqlite3.Connection, name: str, token: str) -> bool:
    row = conn.execute("SELECT feed_token_hash FROM outputs WHERE name = ?", (name,)).fetchone()
    return row is not None and hmac.compare_digest(row["feed_token_hash"], hash_token(token))


def record_published(
    conn: sqlite3.Connection,
    name: str,
    count: int,
    *,
    now: datetime,
    sources: Iterable[str] = (),
    groups: Mapping[str, str] | None,
) -> None:
    """Record a publish: the Shrink Guard compares the next Compile with these values.

    With ``groups`` None the next Compile skips the shrink check for this Output.
    """
    last_groups = json.dumps(groups, sort_keys=True) if groups is not None else None
    conn.execute(
        "UPDATE outputs SET last_count = ?, last_published_at = ?, last_sources = ?, "
        "last_groups = ? WHERE name = ?",
        (count, ts(now), json.dumps(sorted(sources)), last_groups, name),
    )
