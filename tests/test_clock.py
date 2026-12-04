# SPDX-License-Identifier: AGPL-3.0-only
import contextlib
import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pytest

from threatcull.clock import TS_FORMAT, display_zone, epoch, is_ts, ts, utcnow
from threatcull.store.sightings import as_text


def test_ts_is_utc_iso_seconds() -> None:
    aest = timezone(timedelta(hours=10))
    assert ts(datetime(2026, 9, 24, 22, 0, 5, 123, tzinfo=aest)) == "2026-09-24T12:00:05+00:00"


def test_ts_rejects_naive_datetimes() -> None:
    with pytest.raises(ValueError, match="timezone"):
        ts(datetime(2026, 9, 24))  # noqa: DTZ001 - deliberately naive


def test_utcnow_is_aware() -> None:
    assert utcnow().tzinfo is UTC


def test_display_zone_defaults_to_utc(monkeypatch: pytest.MonkeyPatch) -> None:
    assert display_zone() is UTC
    monkeypatch.setenv("TZ", "")
    assert display_zone() is UTC


def test_display_zone_reads_an_iana_name_from_tz(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "Australia/Melbourne")
    assert display_zone() == ZoneInfo("Australia/Melbourne")
    monkeypatch.setenv("TZ", ":Europe/Berlin")  # glibc's leading colon
    assert display_zone() == ZoneInfo("Europe/Berlin")


def test_display_zone_rejects_an_unknown_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "Mars/Olympus_Mons")
    with pytest.raises(ZoneInfoNotFoundError):
        display_zone()


def test_ts_writes_the_ts_format() -> None:
    moment = datetime(2026, 1, 31, 12, 0, 5, tzinfo=timezone(timedelta(hours=11)))
    assert ts(moment) == moment.astimezone(UTC).strftime(TS_FORMAT)


_EPOCH_AS_TEXT = "SELECT " + as_text("?")


def test_sqlite_writes_the_same_text_as_ts() -> None:
    moment = datetime(2026, 1, 31, 1, 2, 3, tzinfo=UTC)
    with contextlib.closing(sqlite3.connect(":memory:")) as conn:
        (text,) = conn.execute(_EPOCH_AS_TEXT, (epoch(moment),)).fetchone()
    assert text == ts(moment)


def test_is_ts_accepts_what_ts_writes() -> None:
    assert is_ts(ts(datetime(2026, 1, 31, 12, 0, tzinfo=UTC)))


@pytest.mark.parametrize(
    "value",
    [
        "",
        "2026-01-31",
        "2026-01-31T12:00:00",
        "2026-01-31T12:00:00Z",
        "2026-01-31T12:00:00+01:00",
        "2026-01-31T12:00:00.5+00:00",
        "2026-02-30T12:00:00+00:00",
        "2026-1-31T12:00:00+00:00",
        " 2026-01-31T12:00:00+00:00",
    ],
)
def test_is_ts_refuses_any_other_text(value: str) -> None:
    assert not is_ts(value)
