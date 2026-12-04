# SPDX-License-Identifier: AGPL-3.0-only
"""Form helpers that several HTML page modules share."""

from __future__ import annotations

from fastapi import UploadFile
from pydantic import ValidationError


def validation_message(exc: ValidationError) -> str:
    """Every error in ``exc`` as ``field: message``, joined with ``; `` for an inline error."""
    return "; ".join(
        f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
    )


def read_upload(file: UploadFile | None, limit: int) -> bytes:
    """The uploaded file's bytes, read at most one byte past ``limit``.

    The one extra byte lets the parser that owns ``limit`` refuse the file with its
    own message. ValueError when no file was chosen.
    """
    if file is None or not file.filename:
        raise ValueError("Choose a file to import.")
    return file.file.read(limit + 1)
