# SPDX-License-Identifier: AGPL-3.0-only
"""Operator Settings, persisted as JSON values in the settings table."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import asdict, dataclass, fields
from types import MappingProxyType
from typing import Final

from threatcull.store.db import transaction

MAX_FROZEN_AFTER_DAYS = 3650

# The inclusive range of each whole-number setting. Settings refuses a value outside it,
# and the configuration import builds its field limits from this table, so a bound
# changes here and nowhere else.
INT_BOUNDS: Final[Mapping[str, tuple[int, int]]] = MappingProxyType(
    {
        "active_window_days": (1, 365),
        "retention_days": (1, 3650),
        "stale_after_hours": (1, 8760),
        "tier_high": (1, 100),
        "tier_medium": (1, 100),
        "frozen_after_days": (1, MAX_FROZEN_AFTER_DAYS),
    }
)


@dataclass(frozen=True, slots=True)
class Settings:
    """The operator's Compile and scoring settings. A Settings value is always valid.

    Building one checks every bound in ``INT_BOUNDS``, keeps ``tier_medium`` below
    ``tier_high`` and ``retention_days`` at or above ``active_window_days``, and keeps
    both ratios strictly between 0 and 1; anything else raises ``ValueError`` with a
    message that starts with "setting".
    """

    active_window_days: int = 7
    retention_days: int = 30
    stale_after_hours: int = 72
    tier_high: int = 3
    tier_medium: int = 2
    max_shrink: float = 0.5
    max_stale_ratio: float = 0.3
    frozen_after_days: int = 30

    def __post_init__(self) -> None:
        for name, (low, high) in INT_BOUNDS.items():
            if not low <= getattr(self, name) <= high:
                raise ValueError(f"setting {name} must be {low} to {high}")
        if self.tier_medium >= self.tier_high:
            raise ValueError("setting tiers need 1 <= tier_medium < tier_high")
        if self.retention_days < self.active_window_days:
            raise ValueError("setting retention_days must be >= active_window_days")
        if not 0 < self.max_shrink < 1 or not 0 < self.max_stale_ratio < 1:
            raise ValueError("setting ratios must be between 0 and 1")


_KNOWN = frozenset(f.name for f in fields(Settings))


def load_settings(conn: sqlite3.Connection) -> Settings:
    stored = {
        row["key"]: json.loads(row["value"])
        for row in conn.execute("SELECT key, value FROM settings")
        if row["key"] in _KNOWN
    }
    return Settings(**stored)


def save_settings(conn: sqlite3.Connection, settings: Settings) -> None:
    with transaction(conn):
        conn.executemany(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [(key, json.dumps(value)) for key, value in asdict(settings).items()],
        )
