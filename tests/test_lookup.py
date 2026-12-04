# SPDX-License-Identifier: AGPL-3.0-only
import sqlite3
from datetime import datetime
from pathlib import Path

from tests.factories import apply_listing, make_entry
from threatcull.compiling import compile_outputs
from threatcull.indicators import Indicator
from threatcull.lookup import lookup
from threatcull.outputs.files import output_path
from threatcull.store.allowlist import add_entry
from threatcull.store.outputs import ensure_default_outputs, list_outputs
from threatcull.store.sources import sync_catalog


def _setup(conn: sqlite3.Connection, now: datetime) -> None:
    sync_catalog(
        conn,
        [
            make_entry(id="a", url="https://a.example/1", default_enabled=True, name="Source A"),
            make_entry(id="b", url="https://b.example/1", default_enabled=True, name="Source B"),
            make_entry(id="c", url="https://c.example/1", default_enabled=True, name="Source C"),
        ],
    )
    ensure_default_outputs(conn)
    for source_id in ("a", "b", "c"):
        apply_listing(
            conn, source_id, {Indicator("45.9.20.1", "ip")}, now=now, etag=None, last_modified=None
        )


def test_lookup_explains_sources_score_and_outputs(conn: sqlite3.Connection, now: datetime) -> None:
    _setup(conn, now)
    result = lookup(conn, " 45.9.20.1 ", now=now)
    assert result is not None
    assert [s.source_name for s in result.sightings] == ["Source A", "Source B", "Source C"]
    assert (result.score, result.tier, result.allowlisted_by) == (3, "high", None)
    assert result.eligible_outputs == ("ip-high", "ip-medium")


def test_lookup_reports_the_allowlist_reason(conn: sqlite3.Connection, now: datetime) -> None:
    _setup(conn, now)
    add_entry(conn, "45.9.20.0/24", "our partner", now=now)
    result = lookup(conn, "45.9.20.1", now=now)
    assert result is not None
    assert result.allowlisted_by is not None
    assert result.allowlisted_by.note == "our partner"
    assert result.eligible_outputs == ()


def test_unseen_indicator_has_no_score(conn: sqlite3.Connection, now: datetime) -> None:
    _setup(conn, now)
    result = lookup(conn, "example.com", now=now)
    assert result is not None
    assert (result.kind, result.score, result.tier, result.sightings) == ("domain", 0, None, ())


def test_invalid_or_private_values_return_none(conn: sqlite3.Connection, now: datetime) -> None:
    assert lookup(conn, "192.168.1.10", now=now) is None
    assert lookup(conn, "not a thing", now=now) is None


def test_lookup_reports_an_allowlisted_subdomain(conn: sqlite3.Connection, now: datetime) -> None:
    _setup(conn, now)
    apply_listing(
        conn, "a", {Indicator("example.com", "domain")}, now=now, etag=None, last_modified=None
    )
    add_entry(conn, "login.example.com", "staff sign-in", now=now)
    result = lookup(conn, "example.com", now=now)
    assert result is not None
    assert result.allowlisted_by is not None
    assert result.allowlisted_by.value == "login.example.com"
    assert result.eligible_outputs == ()


def _indicator(value: str) -> Indicator:
    if value.endswith(".test"):
        return Indicator(value, "domain")
    return Indicator(value, "cidr" if "/" in value else "ip")


def test_lookup_outputs_match_what_a_compile_publishes(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    sync_catalog(
        conn,
        [
            make_entry(id="a", url="https://a.example/1", default_enabled=True),
            make_entry(id="b", url="https://b.example/1", default_enabled=True, category="c2"),
            make_entry(id="c", url="https://c.example/1", default_enabled=True),
            make_entry(
                id="d",
                url="https://d.example/1",
                default_enabled=True,
                kind="domain",
                category="phishing",
            ),
            make_entry(
                id="e",
                url="https://e.example/1",
                default_enabled=True,
                kind="domain",
                category="spam",
            ),
        ],
    )
    ensure_default_outputs(conn)
    listings = {
        "a": ("45.9.20.1", "45.9.20.2", "45.9.20.3", "45.9.21.0/24"),
        "b": ("45.9.20.1", "45.9.20.2", "45.9.21.0/24"),
        "c": ("45.9.20.1",),
        "d": ("evil.test", "both.test"),
        "e": ("spam.test", "both.test"),
    }
    for source_id, values in listings.items():
        indicators = {_indicator(value) for value in values}
        apply_listing(conn, source_id, indicators, now=now, etag=None, last_modified=None)
    out_dir = tmp_path / "outputs"
    assert compile_outputs(conn, out_dir, now=now).status == "ok"
    specs = list_outputs(conn)
    published = {
        spec.name: set(output_path(out_dir, spec).read_text(encoding="utf-8").split())
        for spec in specs
    }
    eligible: dict[str, tuple[str, ...]] = {}
    for value in ("45.9.20.1", "45.9.20.2", "45.9.20.3", "45.9.21.0/24", "evil.test", "both.test"):
        result = lookup(conn, value, now=now)
        assert result is not None
        eligible[value] = result.eligible_outputs
        publishing = tuple(spec.name for spec in specs if value in published[spec.name])
        assert eligible[value] == publishing, value
    # The comparison covers several Outputs, one, and none.
    assert eligible["45.9.20.1"] == ("ip-high", "ip-medium")
    assert eligible["45.9.20.2"] == ("ip-medium",)
    assert eligible["both.test"] == ("domains-malicious", "domains-spam")
    assert eligible["45.9.21.0/24"] == ()
