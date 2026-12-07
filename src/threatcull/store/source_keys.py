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
from threatcull.source_key import SendAs, SourceKey, check_url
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


def remove_source_key(conn: sqlite3.Connection, source_id: str) -> bool:
    """Remove a Source's key; False when it had none."""
    return conn.execute("DELETE FROM source_keys WHERE source_id = ?", (source_id,)).rowcount > 0


def get_source_key(conn: sqlite3.Connection, source_id: str) -> SourceKey | None:
    """The key a Fetch sends for ``source_id``, or None. Only the Fetch calls this."""
    row = conn.execute(
        "SELECT send_as, name, secret FROM source_keys WHERE source_id = ?", (source_id,)
    ).fetchone()
    if row is None:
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


def mark_needs_key(conn: sqlite3.Connection, source_id: str) -> None:
    """Disable a Source that needs a key it does not have, saying why."""
    conn.execute(
        "UPDATE sources SET enabled = 0, disabled_reason = ? WHERE id = ?",
        (NEEDS_KEY_REASON, source_id),
    )
