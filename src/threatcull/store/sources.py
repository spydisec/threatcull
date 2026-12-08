# SPDX-License-Identifier: AGPL-3.0-only
"""Sources: Catalog sync, enablement and the rules for custom Sources."""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse, urlsplit

from threatcull.catalog import CatalogEntry, Category, SourceRole
from threatcull.datadir import imports_dir
from threatcull.indicators import SourceKind
from threatcull.parsers import SourceFormat
from threatcull.source_key import same_origin, url_names_parameter
from threatcull.store.db import transaction
from threatcull.store.errors import AlreadyExistsError, NotFoundError, PolicyError

log = logging.getLogger(__name__)

REMOVED_FROM_CATALOG_REASON = "Removed from the Catalog"
_CUSTOM_ID = re.compile(r"^custom-[a-z0-9][a-z0-9-]{0,54}$")
# What a custom Source id looks like, in the words every refusal uses.
CUSTOM_ID_SHAPE = "look like custom-my-feed: lowercase letters, digits and dashes"
_CUSTOM_SCHEMES = ("https://", "http://", "file://")
# Source names end up in Output comment headers: a newline there could inject lines.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True, slots=True)
class ParseDefinition:
    """Everything that decides which list a Source downloads and how that list parses.

    The one owner of these fields: the Fetch's content digest covers them, and a
    custom Source edit or a Catalog sync that changes any of them clears the stored
    ETag and Last-Modified. A field added here reaches all three without further changes.
    """

    url: str
    format: SourceFormat
    kind: SourceKind
    csv_column: int = 0
    json_keys: tuple[str, ...] = ()

    @classmethod
    def of(cls, source: Any) -> ParseDefinition:
        """The parse fields of ``source``, read by name from any object that has them all."""
        return cls(**{name: getattr(source, name) for name in _PARSE_FIELDS})

    def digest_parts(self) -> tuple[str, ...]:
        """The fields as strings in declaration order, with ``json_keys`` spread out."""
        parts: list[str] = []
        for name in _PARSE_FIELDS:
            value = getattr(self, name)
            parts.extend(value if isinstance(value, tuple) else (str(value),))
        return tuple(parts)

    def column_values(self) -> tuple[str | int, ...]:
        """The values as the ``sources`` table stores them, in ``_PARSE_FIELDS`` order."""
        return tuple(
            json.dumps(list(value)) if isinstance(value, tuple) else value
            for value in (getattr(self, name) for name in _PARSE_FIELDS)
        )


# The ParseDefinition fields double as ``sources`` column names.
_PARSE_FIELDS = tuple(f.name for f in fields(ParseDefinition))
_CLEAR_VALIDATORS_ON_PARSE_CHANGE = f"""
UPDATE sources SET etag = NULL, last_modified = NULL
WHERE id = ?
  AND ({", ".join(_PARSE_FIELDS)}) IS NOT ({", ".join("?" for _ in _PARSE_FIELDS)})
"""  # noqa: S608 (only module constants are interpolated)


@dataclass(frozen=True, slots=True)
class Source:
    id: str
    name: str
    family: str
    url: str
    format: SourceFormat
    kind: SourceKind
    role: SourceRole
    category: str
    refresh_minutes: int
    csv_column: int
    json_keys: tuple[str, ...]
    custom: bool
    enabled: bool
    disabled_reason: str | None
    etag: str | None
    last_modified: str | None
    last_success_at: str | None
    last_attempt_at: str | None
    last_error: str | None
    last_changed_at: str | None

    @property
    def parse_definition(self) -> ParseDefinition:
        """The fields that decide which list this Source downloads and how it parses."""
        return ParseDefinition.of(self)


def _to_source(row: sqlite3.Row) -> Source:
    return Source(
        id=row["id"],
        name=row["name"],
        family=row["family"],
        url=row["url"],
        format=row["format"],
        kind=row["kind"],
        role=row["role"],
        category=row["category"],
        refresh_minutes=row["refresh_minutes"],
        csv_column=row["csv_column"],
        json_keys=tuple(json.loads(row["json_keys"])),
        custom=bool(row["custom"]),
        enabled=bool(row["enabled"]),
        disabled_reason=row["disabled_reason"],
        etag=row["etag"],
        last_modified=row["last_modified"],
        last_success_at=row["last_success_at"],
        last_attempt_at=row["last_attempt_at"],
        last_error=row["last_error"],
        last_changed_at=row["last_changed_at"],
    )


def custom_id_clashes(conn: sqlite3.Connection, entries: Sequence[CatalogEntry]) -> list[str]:
    """The ids of ``entries`` that already belong to custom Sources, sorted."""
    custom = {row["id"] for row in conn.execute("SELECT id FROM sources WHERE custom = 1")}
    return sorted(entry.id for entry in entries if entry.id in custom)


def sync_catalog(
    conn: sqlite3.Connection, entries: Sequence[CatalogEntry], *, enable_new: bool = True
) -> list[str]:
    """Insert new Catalog Sources and refresh metadata, never overriding operator choices.

    ``enable_new=False`` (a Catalog update) adds new Sources disabled even when the
    Catalog marks them ``default_enabled``: the operator decides.

    A custom Source is never touched, whatever the Catalog says: an entry with a custom
    Source's id is skipped (and logged), so a Catalog can't repoint a custom Source or
    the key it carries. Returns the skipped ids.
    """
    clashes = custom_id_clashes(conn, entries)
    if clashes:
        log.warning("Catalog entries skipped, their ids belong to custom Sources: %s", clashes)
    with transaction(conn):
        for entry in entries:
            if entry.id in clashes:
                continue
            enabled = entry.default_enabled and enable_new
            params = entry.model_dump(mode="json", exclude={"default_enabled", "notes"})
            params["json_keys"] = json.dumps(list(entry.json_keys))
            params["enabled"] = int(enabled)
            params["removed_reason"] = REMOVED_FROM_CATALOG_REASON
            definition = ParseDefinition.of(entry)
            conn.execute(_CLEAR_VALIDATORS_ON_PARSE_CHANGE, (entry.id, *definition.column_values()))
            conn.execute(
                """
                INSERT INTO sources (id, name, family, url, format, kind, role, category,
                    refresh_minutes, csv_column, json_keys, custom, enabled)
                VALUES (:id, :name, :family, :url, :format, :kind, :role, :category,
                    :refresh_minutes, :csv_column, :json_keys, 0, :enabled)
                ON CONFLICT (id) DO UPDATE SET
                    name = excluded.name, family = excluded.family, url = excluded.url,
                    format = excluded.format, kind = excluded.kind, role = excluded.role,
                    category = excluded.category, refresh_minutes = excluded.refresh_minutes,
                    csv_column = excluded.csv_column, json_keys = excluded.json_keys,
                    disabled_reason = NULLIF(disabled_reason, :removed_reason)
                WHERE sources.custom = 0
                """,
                params,
            )
        # A Source the Catalog dropped is disabled and says so, also when the operator
        # had already disabled it.
        known = {entry.id for entry in entries}
        stale_ids = [
            row["id"]
            for row in conn.execute("SELECT id FROM sources WHERE custom = 0")
            if row["id"] not in known
        ]
        conn.executemany(
            "UPDATE sources SET enabled = 0, disabled_reason = ? WHERE id = ?",
            [(REMOVED_FROM_CATALOG_REASON, source_id) for source_id in stale_ids],
        )
    return clashes


def list_sources(
    conn: sqlite3.Connection, *, enabled_only: bool = False, role: SourceRole | None = None
) -> list[Source]:
    rows = conn.execute(
        """
        SELECT * FROM sources
        WHERE (:enabled_only = 0 OR enabled = 1) AND (:role IS NULL OR role = :role)
        ORDER BY role DESC, id
        """,
        {"enabled_only": int(enabled_only), "role": role},
    )
    return [_to_source(row) for row in rows]


def get_source(conn: sqlite3.Connection, source_id: str) -> Source:
    row = conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,)).fetchone()
    if row is None:
        raise NotFoundError(f"no Source with id {source_id!r}")
    return _to_source(row)


def set_enabled(conn: sqlite3.Connection, source_id: str, enabled: bool) -> Source:
    """Enable or disable a Source; every path (web, API, CLI, config import) comes here.

    ``NotFoundError`` for an unknown id. ``PolicyError`` for enabling a Source the Catalog
    dropped (the next Catalog sync would disable it again) or a custom Source still waiting
    for the key an import asked for (it would fetch without it). Disabling a dropped Source
    leaves it as it is, so its reason, and the refusal, stay.
    """
    source = get_source(conn, source_id)
    dropped = not source.custom and source.disabled_reason == REMOVED_FROM_CATALOG_REASON
    if dropped and not enabled:
        return source
    if enabled and dropped:
        raise PolicyError(
            f"{source_id} stays disabled: the Catalog no longer lists it. "
            "To keep using the feed, add it as your own list."
        )
    if enabled and _waiting_for_key(conn, source_id):
        raise PolicyError(
            f"{source_id} needs its key first: add it with "
            f"`threatcull sources set-key {source_id}` or on the Sources page, then enable it."
        )
    conn.execute(
        "UPDATE sources SET enabled = ?, disabled_reason = NULL WHERE id = ?",
        (int(enabled), source_id),
    )
    return get_source(conn, source_id)


def _waiting_for_key(conn: sqlite3.Connection, source_id: str) -> bool:
    """Whether an import asked for this Source's key and none is stored yet.

    Reads ``store.source_keys``' tables directly: that module imports this one.
    """
    row = conn.execute(
        "SELECT 1 FROM wanted_source_keys w WHERE w.source_id = ? "
        "AND NOT EXISTS (SELECT 1 FROM source_keys k WHERE k.source_id = w.source_id)",
        (source_id,),
    ).fetchone()
    return row is not None


def add_custom_source(
    conn: sqlite3.Connection,
    *,
    source_id: str,
    name: str,
    url: str,
    fmt: SourceFormat,
    kind: SourceKind,
    category: Category,
    csv_column: int = 0,
    json_keys: tuple[str, ...] = (),
    role: SourceRole = "blocklist",
) -> Source:
    """Add a custom Source, disabled. An allowlist Source feeds the Allowlist;
    a blocklist Source is scored like any Catalog blocklist."""
    _check_custom(source_id, name, url, csv_column)
    category = custom_category(role, category)
    if conn.execute("SELECT 1 FROM sources WHERE id = ?", (source_id,)).fetchone():
        raise AlreadyExistsError(f"{source_id} is already taken")
    conn.execute(
        """
        INSERT INTO sources (id, name, family, url, format, kind, role, category,
            refresh_minutes, csv_column, json_keys, custom, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 60, ?, ?, 1, 0)
        """,
        (
            source_id,
            name,
            source_id,
            url,
            fmt,
            kind,
            role,
            category,
            csv_column,
            json.dumps(list(json_keys)),
        ),
    )
    return get_source(conn, source_id)


def create_custom_source(
    conn: sqlite3.Connection,
    *,
    source_id: str | None,
    name: str,
    url: str,
    fmt: SourceFormat,
    kind: SourceKind,
    category: Category,
    csv_column: int = 0,
    json_keys: tuple[str, ...] = (),
    role: SourceRole = "blocklist",
    enabled: bool,
) -> Source:
    """Add the custom Source an operator asked for, enabled or not, in one transaction.

    This is the CLI's and the web form's "add a custom Source". Without a
    ``source_id`` the Source gets ``new_custom_id(name)``; its category is
    ``custom_category(role, category)``. Refusals are ``add_custom_source``'s
    (``ValueError``, ``AlreadyExistsError``), and on one nothing is written.
    """
    with transaction(conn):
        source = add_custom_source(
            conn,
            source_id=source_id or new_custom_id(conn, name),
            name=name,
            url=url,
            fmt=fmt,
            kind=kind,
            category=custom_category(role, category),
            csv_column=csv_column,
            json_keys=json_keys,
            role=role,
        )
        if enabled:
            source = set_enabled(conn, source.id, True)
    return source


def new_custom_id(conn: sqlite3.Connection, name: str) -> str:
    """A free ``custom-<slug>`` id made from ``name``, with ``-2``, ``-3``... on a clash."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48].strip("-") or "source"
    candidate, n = f"custom-{slug}", 1
    while conn.execute("SELECT 1 FROM sources WHERE id = ?", (candidate,)).fetchone():
        n += 1
        candidate = f"custom-{slug}-{n}"
    return candidate


def is_custom_id(source_id: str) -> bool:
    """Whether ``source_id`` has the shape of a custom Source id, such as ``custom-my-feed``.

    The CLI, the web form and ``add_custom_source`` all check ids with this one rule,
    and their refusals describe it with ``CUSTOM_ID_SHAPE``.
    """
    return _CUSTOM_ID.fullmatch(source_id) is not None


def custom_category(role: SourceRole, category: Category) -> Category:
    """The category a new custom Source files under.

    Only blocklists use a category. An allowlist Source files as ``infrastructure``
    whatever the operator picked, so the CLI and the web form store the same value.
    """
    return category if role == "blocklist" else "infrastructure"


def _check_custom(source_id: str, name: str, url: str, csv_column: int) -> None:
    """Refuse a custom Source definition every path (CLI, web, import) must refuse."""
    if not is_custom_id(source_id):
        raise ValueError(f"custom Source ids {CUSTOM_ID_SHAPE}")
    if not name.strip():
        raise ValueError("a custom Source needs a name")
    if _CONTROL_CHARS.search(name):
        raise ValueError("custom Source names cannot contain control characters")
    if not url.startswith(_CUSTOM_SCHEMES):
        raise ValueError("custom Source URLs must use https://, http:// or file://")
    try:
        parts = urlsplit(url)
        valid = bool(parts.path) if parts.scheme == "file" else bool(parts.hostname)
    except ValueError:
        valid = False
    if not valid:
        raise ValueError(f"{url!r} is not a valid URL")
    if _CONTROL_CHARS.search(url):
        raise ValueError("custom Source URLs cannot contain control characters")
    if csv_column < 0:
        raise ValueError("the CSV column of a custom Source must be 0 or more")


def web_file_url_error(url: str, data_dir: Path) -> str | None:
    """Why a ``file://`` Source URL is refused from the web UI; ``None`` if allowed.

    A logged-in web user must not turn ThreatCull into a reader of arbitrary
    server files, so web-added ``file://`` Sources are confined to
    ``<data-dir>/imports/``: the path is resolved (``..`` and symlinks
    followed) and must land strictly inside that directory. Other schemes
    are not this function's business (``None``). The CLI keeps full
    ``file://`` access; whoever runs it already has the shell.
    """
    if not url.lower().startswith("file:"):
        return None
    imports = imports_dir(data_dir).resolve()
    refusal = (
        f"file:// Sources added here must be files under {imports}/ "
        "(copy the file there; the CLI can use any path)"
    )
    parsed = urlparse(url)
    if parsed.netloc not in ("", "localhost"):
        return refusal
    target = Path(unquote(parsed.path)).resolve()
    if target == imports or not target.is_relative_to(imports):
        return refusal
    return None


def update_custom_source(
    conn: sqlite3.Connection,
    *,
    source_id: str,
    name: str,
    url: str,
    fmt: SourceFormat,
    kind: SourceKind,
    category: Category,
    csv_column: int = 0,
    json_keys: tuple[str, ...] = (),
    role: SourceRole = "blocklist",
) -> Source:
    """Replace the definition of an existing custom Source (its enabled state stays).

    When the url or anything that decides parsing changes, the Source's ETag and
    Last-Modified go, so the next Fetch downloads and parses the list again
    instead of accepting a 304 for Sightings parsed the old way.
    """
    _check_custom(source_id, name, url, csv_column)
    category = custom_category(role, category)
    key = conn.execute(
        "SELECT k.send_as, k.name, s.url FROM source_keys AS k JOIN sources AS s "
        "ON s.id = k.source_id WHERE k.source_id = ?",
        (source_id,),
    ).fetchone()
    # Every edit path (the import included) passes here: a Source with a key keeps
    # its scheme, host and port, so an edit can never send the key to another site.
    if key is not None and not same_origin(key["url"], url):
        raise ValueError(
            f"{source_id} has a key and the new URL points to another site, scheme or port: "
            "remove the key first, then change the URL"
        )
    if key is not None and key["send_as"] == "query" and url_names_parameter(url, key["name"]):
        raise ValueError(
            f"remove the {key['name']} parameter from the URL: ThreatCull adds the key itself"
        )
    keys = json.dumps(list(json_keys))
    definition = ParseDefinition(url, fmt, kind, csv_column, json_keys)
    conn.execute(_CLEAR_VALIDATORS_ON_PARSE_CHANGE, (source_id, *definition.column_values()))
    updated = conn.execute(
        "UPDATE sources SET name = ?, url = ?, format = ?, kind = ?, role = ?, category = ?, "
        "csv_column = ?, json_keys = ? WHERE id = ? AND custom = 1",
        (
            name,
            url,
            fmt,
            kind,
            role,
            category,
            csv_column,
            keys,
            source_id,
        ),
    ).rowcount
    if updated == 0:
        raise NotFoundError(f"no custom Source {source_id}")
    return get_source(conn, source_id)
