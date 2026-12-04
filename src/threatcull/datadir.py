# SPDX-License-Identifier: AGPL-3.0-only
"""The data directory: its layout, its permissions and the locks that guard it.

Only this module knows what the files and folders inside the data directory are
called. Everything else asks for a path (``database_path(data_dir)``), so moving
or renaming one is a change here alone.
"""

from __future__ import annotations

import contextlib
import fcntl
import logging
import os
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

log = logging.getLogger(__name__)

PRIVATE_MODE = 0o700
_OTHERS_BITS = 0o077

_DATABASE = "threatcull.db"

# In WAL mode SQLite keeps a write-ahead log and a shared-memory index beside a
# database file, named after it with these suffixes.
WAL_SUFFIX = "-wal"
SHM_SUFFIX = "-shm"


class Sidecars(NamedTuple):
    wal: Path
    shm: Path


def database_path(data_dir: Path) -> Path:
    """The SQLite database."""
    return data_dir / _DATABASE


def sidecars(db_path: Path) -> Sidecars:
    """The files SQLite keeps beside the database file ``db_path``; they belong to it."""
    return Sidecars(
        wal=db_path.with_name(db_path.name + WAL_SUFFIX),
        shm=db_path.with_name(db_path.name + SHM_SUFFIX),
    )


def database_sidecars(data_dir: Path) -> Sidecars:
    """The sidecars of the data directory's database."""
    return sidecars(database_path(data_dir))


def outputs_dir(data_dir: Path) -> Path:
    """Where a Compile publishes the Output files that the feed routes serve."""
    return data_dir / "outputs"


def imports_dir(data_dir: Path) -> Path:
    """Where ``file://`` Sources added from the web UI must live (the CLI may read any path)."""
    return data_dir / "imports"


def backups_dir(data_dir: Path) -> Path:
    """Where ``backup create`` and a restore's safety copy write by default."""
    return data_dir / "backups"


def catalog_path(data_dir: Path) -> Path:
    """A downloaded Catalog, used instead of the shipped one while it is newer."""
    return data_dir / "catalog.yaml"


def secret_key_path(data_dir: Path) -> Path:
    """The key that signs web sessions."""
    return data_dir / "secret.key"


def lock_path(data_dir: Path) -> Path:
    """The lock file ``serve``, ``run`` and ``db`` hold (see :func:`data_dir_lock`)."""
    return data_dir / "threatcull.lock"


def database_lock_path(data_dir: Path) -> Path:
    """The lock file every database user holds (see :func:`database_lock`)."""
    return data_dir / "threatcull.db.lock"


class DataDirError(Exception):
    """The data directory exists but this process cannot use it (one line for the operator)."""


def ensure_data_dir(path: Path) -> None:
    """Create ``path`` with mode 0700 if missing; warn if an existing one is open to others.

    A directory the operator chose and created stays as it is (never
    chmodded); ThreatCull only says when group or other users can get in.
    Missing parent directories are created with the usual umask. Raises
    ``DataDirError`` (one line with the ``chown`` fix) when the directory cannot be
    created or written, typically a bind mount Docker created as root.
    """
    try:
        path.mkdir(mode=PRIVATE_MODE, parents=True)
    except FileExistsError:
        pass
    except PermissionError as exc:
        # A missing directory whose parent this process cannot write.
        raise DataDirError(
            f"cannot create data directory {path}: {exc.strerror}; create it and "
            f"run chown {os.getuid()}:{os.getgid()} {path} on the host"
        ) from None
    else:
        path.chmod(PRIVATE_MODE)  # mkdir's mode is masked by the umask
        return
    # Writability first: a root-owned bind mount is an error, not a loose-mode warning.
    if not os.access(path, os.W_OK | os.X_OK):
        uid, gid = os.getuid(), os.getgid()
        raise DataDirError(
            f"data directory {path} is not writable by uid {uid}: "
            f"run chown {uid}:{gid} {path} on the host"
        )
    mode = path.stat().st_mode
    if mode & _OTHERS_BITS:
        log.warning(
            "data directory %s is readable by other users (mode %o); "
            "consider chmod 700: it holds the database and the session secret",
            path,
            mode & 0o777,
        )


class DataDirLocked(Exception):  # noqa: N818 (name fixed by the restore interface)
    """Another ThreatCull process (serve or run) holds the data directory."""


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    fd = os.open(lock_path(path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DataDirLocked(f"ThreatCull is running on {path}: stop it first") from None
        yield
    finally:
        os.close(fd)  # closing the descriptor drops the flock


def data_dir_lock(path: Path) -> contextlib.AbstractContextManager[None]:
    """Hold an exclusive lock on the data directory for the ``with`` block.

    ``serve`` and ``run`` take it so that a restore (or a second server) cannot touch the
    database underneath them. The lock file stays after release; only the flock matters, and
    the kernel drops it when the process dies. Raises ``DataDirLocked`` if another process
    holds it. POSIX only.
    """
    return _locked(path)


@contextlib.contextmanager
def _db_locked(path: Path, *, exclusive: bool) -> Iterator[None]:
    fd = os.open(database_lock_path(path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            if exclusive:
                raise DataDirLocked(
                    f"ThreatCull or another threatcull command is using the database in "
                    f"{path}: stop it first"
                ) from None
            raise DataDirLocked(
                f"a restore is running on {path}: try again when it finishes"
            ) from None
        yield
    finally:
        os.close(fd)


def database_lock(path: Path, *, exclusive: bool) -> contextlib.AbstractContextManager[None]:
    """Hold the database-access lock for the ``with`` block.

    Every command that opens the database holds it shared, so any number of them can run
    together; ``backup restore`` holds it exclusive, so it never swaps the file under an
    open connection, and nothing opens the database mid-swap. Raises ``DataDirLocked``
    when the other kind is held. Separate from ``data_dir_lock``, which keeps a second
    ``serve`` or ``run`` out. POSIX only.
    """
    return _db_locked(path, exclusive=exclusive)


def storage_bytes(path: Path) -> tuple[int, int]:
    """Disk used by the database (with its WAL files) and by the published Outputs."""
    database = sum(_size(file) for file in (database_path(path), *database_sidecars(path)))
    published = outputs_dir(path)
    outputs = sum(_size(entry) for entry in published.iterdir()) if published.is_dir() else 0
    return database, outputs


def _size(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() else 0
    except OSError:
        return 0
