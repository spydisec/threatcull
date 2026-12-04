# SPDX-License-Identifier: AGPL-3.0-only
"""The login session: the per-install secret that signs the session cookie."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from threatcull.datadir import secret_key_path

SECRET_LENGTH = 32


def _read_key(path: Path) -> bytes | None:
    """Read an existing secret file, or ``None`` if it does not exist.

    A file that exists but isn't exactly ``SECRET_LENGTH`` bytes is never a
    partially-written or corrupted key silently accepted: it's a clear error.
    """
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    if len(data) != SECRET_LENGTH:
        raise ValueError(
            f"{path} is {len(data)} bytes, not the expected {SECRET_LENGTH}-byte secret "
            "(partially written or corrupted); delete it to regenerate, or restore a backup"
        )
    return data


def load_or_create_secret(data_dir: Path) -> bytes:
    """Return the per-install session secret, creating it (mode 0600) if missing.

    Safe under concurrent callers (threads or processes): the key is written in
    full to a uniquely-named temp file in ``data_dir`` (mode 0600 from creation,
    fsynced before anyone can see it), then published under its final name with
    ``os.link``, which fails rather than truncating/overwriting if another
    caller already published one. No reader can ever observe a file that
    exists but is only partially written.
    """
    path = secret_key_path(data_dir)
    existing = _read_key(path)
    if existing is not None:
        return existing

    data_dir.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_bytes(SECRET_LENGTH)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, secret)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        try:
            os.link(tmp_path, path)
        except FileExistsError:
            # Another caller published a key first; use theirs, not ours.
            published = _read_key(path)
            if published is None:  # pragma: no cover - only if it vanished again
                raise
            return published
    finally:
        tmp_path.unlink(missing_ok=True)
    return secret
