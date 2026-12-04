# SPDX-License-Identifier: AGPL-3.0-only
import contextlib
import sqlite3
from pathlib import Path

import pytest

from threatcull.datadir import sidecars
from threatcull.store.db import connect
from threatcull.store.maintenance import compact


def test_compact_shrinks_the_file_and_empties_the_log(tmp_path: Path) -> None:
    path = tmp_path / "compact.db"
    with contextlib.closing(connect(path)) as conn:
        conn.execute("CREATE TABLE filler (blob BLOB)")
        conn.executemany("INSERT INTO filler VALUES (?)", [(b"x" * 4096,)] * 500)
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("DELETE FROM filler")
        before = path.stat().st_size
        assert sidecars(path).wal.stat().st_size > 0

        compact(conn)

        assert path.stat().st_size < before
        assert sidecars(path).wal.stat().st_size == 0


def test_compact_raises_where_the_compile_upkeep_would_log(tmp_path: Path) -> None:
    path = tmp_path / "busy.db"
    with contextlib.closing(connect(path)) as conn:
        conn.execute("BEGIN")
        with pytest.raises(sqlite3.OperationalError):
            compact(conn)  # VACUUM cannot run inside a transaction
