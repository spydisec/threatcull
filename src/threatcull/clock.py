# SPDX-License-Identifier: AGPL-3.0-only
"""The one place timestamps are made: UTC, ISO-8601, second precision.

Stored times stay UTC. Only the web UI converts them, to the zone in ``TZ``.
"""

import os
import re
from datetime import UTC, datetime, tzinfo
from zoneinfo import ZoneInfo

TZ_ENV_VAR = "TZ"

TS_FORMAT = "%Y-%m-%dT%H:%M:%S+00:00"
"""The text form of every stored timestamp, as a strftime format.

Python and SQLite both read it, so SQL that turns a stored epoch into text writes the
same form as :func:`ts`.
"""

_TS_SHAPE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")


def utcnow() -> datetime:
    return datetime.now(UTC)


def ts(dt: datetime) -> str:
    """``dt`` as stored text in the form ``TS_FORMAT`` names."""
    if dt.tzinfo is None:
        raise ValueError("timestamps need a timezone")
    # isoformat writes TS_FORMAT for a UTC time, and pads the year to four digits.
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def is_ts(value: str) -> bool:
    """True for exactly the text :func:`ts` writes: a real UTC time, second precision."""
    if not _TS_SHAPE.fullmatch(value):
        return False
    try:
        datetime.strptime(value, TS_FORMAT)  # noqa: DTZ007 - the format fixes UTC
    except ValueError:
        return False
    return True


def epoch(dt: datetime) -> int:
    """Whole seconds since 1970, the form the sightings table stores times in."""
    if dt.tzinfo is None:
        raise ValueError("timestamps need a timezone")
    return int(dt.timestamp())


def display_zone() -> tzinfo:
    """The zone the web UI shows times in: the IANA name in ``TZ``, such as
    ``Australia/Melbourne``, or UTC when unset.

    Raises ``ZoneInfoNotFoundError`` (or ``ValueError``) for a name the tz
    database does not know.
    """
    name = os.environ.get(TZ_ENV_VAR, "").strip().removeprefix(":")
    if name in ("", "UTC"):
        return UTC
    return ZoneInfo(name)


def local(stamp: str) -> datetime:
    """A stored ISO-8601 timestamp in the display zone."""
    return datetime.fromisoformat(stamp).astimezone(display_zone())
