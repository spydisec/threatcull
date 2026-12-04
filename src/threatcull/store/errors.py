# SPDX-License-Identifier: AGPL-3.0-only
"""Errors raised by the store."""


class NotFoundError(LookupError):
    """A requested Source, Output, Allowlist entry, user or API token does not exist."""


class AlreadyExistsError(ValueError):
    """A Source, Output, user or API token with that id or name already exists.

    A ValueError, so callers that report invalid input already report this too.
    """


class PolicyError(Exception):
    """An operation the current state does not allow (for example, fetching a disabled Source)."""


class NotOwnerError(PolicyError):
    """The API token exists but belongs to another user; ``owner`` names that user."""

    def __init__(self, name: str, owner: str) -> None:
        super().__init__(f"API token {name!r} belongs to {owner!r}")
        self.name = name
        self.owner = owner
