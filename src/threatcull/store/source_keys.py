# SPDX-License-Identifier: AGPL-3.0-only
"""Keys of custom Sources, stored in the ``source_keys`` table (#116).

Only the Fetch reads a secret back (:func:`get_source_key`). The pages, the API, the
CLI listing and the configuration export ask for a :class:`KeySummary`, which has no
secret in it.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime

from threatcull.clock import ts
from threatcull.source_key import SendAs, SourceKey, check_url, same_origin
from threatcull.store.db import transaction
from threatcull.store.errors import PolicyError
from threatcull.store.sources import get_source

# Why an imported custom Source that needs a key stays disabled.
NEEDS_KEY_REASON = "Needs a key: add it on the Sources page"


@dataclass(frozen=True, slots=True)
class KeySummary:
    """What may be shown about a Source's key: how it is sent, never the key itself."""

    send_as: SendAs
    name: str
    hint: str  # the last 4 characters of a long key, or empty
    updated_at: str

    def describe(self) -> str:
        """``header Auth-Key`` or ``query parameter key``."""
        return f"header {self.name}" if self.send_as == "header" else f"query parameter {self.name}"


def set_source_key(
    conn: sqlite3.Connection, source_id: str, key: SourceKey, *, now: datetime
) -> None:
    """Give a custom Source a key, replacing any key it had.

    Raises ``NotFoundError`` for an unknown Source, ``PolicyError`` for a Catalog
    Source or a ``file://`` one, and ``ValueError`` when the Source's URL already
    has the query parameter the key goes in. A Source the import left disabled
    for want of a key loses that reason (it stays disabled until enabled).
    """
    with transaction(conn):
        source = get_source(conn, source_id)
        if not source.custom:
            raise PolicyError(f"{source_id} is a Catalog Source: only custom Sources take a key")
        if source.url.startswith("file://"):
            raise PolicyError(f"{source_id} reads a local file, which takes no key")
        check_url(source.url, key)
        conn.execute(
            """
            INSERT INTO source_keys (source_id, send_as, name, secret, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT (source_id) DO UPDATE SET
                send_as = excluded.send_as, name = excluded.name,
                secret = excluded.secret, updated_at = excluded.updated_at
            """,
            (source_id, key.send_as, key.name, key.secret, ts(now)),
        )
        conn.execute(
            "UPDATE sources SET disabled_reason = NULL WHERE id = ? AND disabled_reason = ?",
            (source_id, NEEDS_KEY_REASON),
        )
        forget_wanted_key(conn, source_id)
        _forget_validators(conn, source_id)


def remove_source_key(conn: sqlite3.Connection, source_id: str) -> bool:
    """Remove a Source's key; False when it had none."""
    with transaction(conn):
        removed = (
            conn.execute("DELETE FROM source_keys WHERE source_id = ?", (source_id,)).rowcount > 0
        )
        if removed:
            _forget_validators(conn, source_id)
    return removed


def _forget_validators(conn: sqlite3.Connection, source_id: str) -> None:
    """Drop the Source's ETag and Last-Modified when its key changes.

    Another key can select another list behind the same URL, with its own validators:
    the next Fetch downloads the list again instead of trusting a 304.
    """
    conn.execute("UPDATE sources SET etag = NULL, last_modified = NULL WHERE id = ?", (source_id,))


def get_source_key(
    conn: sqlite3.Connection, source_id: str, *, url: str | None = None
) -> SourceKey | None:
    """The key a Fetch sends for ``source_id``, or None. Only the Fetch calls this.

    With ``url``, the key comes back only while the Source's stored URL has the same
    origin as ``url``. One query reads both, so a Fetch that loaded the Source
    earlier never sends a key set for a URL the Source was changed to meanwhile.
    """
    row = conn.execute(
        """
        SELECT k.send_as, k.name, k.secret, s.url
        FROM source_keys k JOIN sources s ON s.id = k.source_id
        WHERE k.source_id = ?
        """,
        (source_id,),
    ).fetchone()
    if row is None or (url is not None and not same_origin(row["url"], url)):
        return None
    return SourceKey(row["send_as"], row["name"], row["secret"])


def key_summaries(conn: sqlite3.Connection) -> dict[str, KeySummary]:
    """Every Source's key summary, by Source id; Sources without a key are absent."""
    summaries: dict[str, KeySummary] = {}
    for row in conn.execute("SELECT * FROM source_keys"):
        key = SourceKey(row["send_as"], row["name"], row["secret"])
        summaries[row["source_id"]] = KeySummary(key.send_as, key.name, key.hint, row["updated_at"])
    return summaries


def key_summary(conn: sqlite3.Connection, source_id: str) -> KeySummary | None:
    """``source_id``'s key summary, or None when it has no key."""
    return key_summaries(conn).get(source_id)


def key_specs(conn: sqlite3.Connection) -> dict[str, tuple[SendAs, str]]:
    """How each Source's key is sent, by Source id: ``(send_as, name)``, never a secret.

    Covers the Sources with a key and those an import left waiting for one, so a
    configuration export keeps the key entry either way.
    """
    specs = wanted_keys(conn)
    for source_id, summary in key_summaries(conn).items():
        specs[source_id] = (summary.send_as, summary.name)
    return specs


def wanted_keys(conn: sqlite3.Connection) -> dict[str, tuple[SendAs, str]]:
    """How the key is sent for each Source an import left waiting for one, by Source id."""
    return {
        row["source_id"]: (row["send_as"], row["name"])
        for row in conn.execute("SELECT source_id, send_as, name FROM wanted_source_keys")
    }


def mark_needs_key(conn: sqlite3.Connection, source_id: str, send_as: SendAs, name: str) -> None:
    """Disable a Source that needs a key it does not have, saying why.

    Remembers how the key is sent until :func:`set_source_key` adds it.
    """
    conn.execute(
        "UPDATE sources SET enabled = 0, disabled_reason = ? WHERE id = ?",
        (NEEDS_KEY_REASON, source_id),
    )
    conn.execute(
        "INSERT OR REPLACE INTO wanted_source_keys (source_id, send_as, name) VALUES (?, ?, ?)",
        (source_id, send_as, name),
    )


def forget_wanted_key(conn: sqlite3.Connection, source_id: str) -> None:
    """The Source no longer waits for a key (it has one, or an import dropped the entry)."""
    conn.execute("DELETE FROM wanted_source_keys WHERE source_id = ?", (source_id,))
