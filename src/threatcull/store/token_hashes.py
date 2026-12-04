# SPDX-License-Identifier: AGPL-3.0-only
"""Hashes of the bearer tokens ThreatCull hands out: Feed Tokens and API tokens.

The database keeps only these hashes, never a token. A hash is the SHA-256 of the
token's UTF-8 bytes, written as 64 lowercase hex characters; config backups carry
hashes in the same form.
"""

from __future__ import annotations

import hashlib
import re

_TOKEN_HASH = re.compile(r"[0-9a-f]{64}")


def hash_token(token: str) -> str:
    """The hash the database stores for ``token``."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_token_hash(value: str) -> bool:
    """True when ``value`` has the form :func:`hash_token` writes."""
    return _TOKEN_HASH.fullmatch(value) is not None
