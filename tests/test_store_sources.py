# SPDX-License-Identifier: AGPL-3.0-only
import sqlite3
from pathlib import Path

import pytest

from tests.factories import apply_listing, make_entry
from threatcull.clock import utcnow
from threatcull.indicators import Indicator
from threatcull.parsers import SourceFormat
from threatcull.store.allowlist import builtin_entries
from threatcull.store.errors import AlreadyExistsError, NotFoundError
from threatcull.store.sources import (
    CUSTOM_ID_SHAPE,
    REMOVED_FROM_CATALOG_REASON,
    ParseDefinition,
    add_custom_source,
    create_custom_source,
    get_source,
    list_sources,
    new_custom_id,
    set_enabled,
    sync_catalog,
    update_custom_source,
    web_file_url_error,
)

ALLOWED = make_entry(id="allowed-list", default_enabled=True)
NONCOMMERCIAL = make_entry(id="nc-list", url="https://example.com/nc.txt")
ALLOW_SOURCE = make_entry(
    id="cdn-ranges",
    url="https://example.com/cdn.txt",
    role="allowlist",
    category="infrastructure",
    default_enabled=True,
)


def test_sync_inserts_catalog_sources_with_default_enablement(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [ALLOWED, NONCOMMERCIAL, ALLOW_SOURCE])
    enabled = {s.id for s in list_sources(conn, enabled_only=True)}
    assert enabled == {"allowed-list", "cdn-ranges"}
    assert get_source(conn, "nc-list").enabled is False


def test_resync_updates_metadata_but_keeps_operator_choices(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [ALLOWED])
    set_enabled(conn, "allowed-list", False)
    sync_catalog(conn, [make_entry(id="allowed-list", name="Renamed", default_enabled=True)])
    source = get_source(conn, "allowed-list")
    assert (source.name, source.enabled) == ("Renamed", False)


def test_sources_dropped_from_catalog_are_disabled_with_reason(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [ALLOWED])
    sync_catalog(conn, [])
    source = get_source(conn, "allowed-list")
    assert (source.enabled, source.disabled_reason) == (False, REMOVED_FROM_CATALOG_REASON)


def test_a_source_back_in_the_catalog_loses_the_removed_reason(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [ALLOWED])
    sync_catalog(conn, [])
    sync_catalog(conn, [ALLOWED])
    source = get_source(conn, "allowed-list")
    assert (source.enabled, source.disabled_reason) == (False, None)  # the operator re-enables it


@pytest.mark.parametrize("name", ["Evil\n# injected", "Tab\tname", "CR\rname", "Nul\x00", "\x1f"])
def test_custom_source_names_reject_control_characters(conn: sqlite3.Connection, name: str) -> None:
    with pytest.raises(ValueError, match="control characters"):
        add_custom_source(
            conn,
            source_id="custom-bad",
            name=name,
            url="https://example.com/x",
            fmt="plain",
            kind="ip",
            category="malicious",
        )


def test_custom_sources(conn: sqlite3.Connection) -> None:
    source = add_custom_source(
        conn,
        source_id="custom-honeypot",
        name="Our honeypot",
        url="file:///data/hp.txt",
        fmt="plain",
        kind="ip",
        category="scanner",
    )
    assert (source.custom, source.enabled) == (True, False)
    assert set_enabled(conn, "custom-honeypot", True).enabled


def test_custom_source_with_a_taken_id_raises_already_exists(conn: sqlite3.Connection) -> None:
    def add() -> None:
        add_custom_source(
            conn,
            source_id="custom-ours",
            name="Ours",
            url="https://example.com/x",
            fmt="plain",
            kind="ip",
            category="malicious",
        )

    add()
    with pytest.raises(AlreadyExistsError, match="custom-ours is already taken"):
        add()


@pytest.mark.parametrize(
    ("source_id", "url"),
    [("honeypot", "file:///x"), ("custom-ok", "ftp://example.com/x")],
)
def test_custom_source_validation(conn: sqlite3.Connection, source_id: str, url: str) -> None:
    with pytest.raises(ValueError, match="custom"):
        add_custom_source(
            conn,
            source_id=source_id,
            name="x",
            url=url,
            fmt="plain",
            kind="ip",
            category="malicious",
        )


def test_unknown_source_raises(conn: sqlite3.Connection) -> None:
    with pytest.raises(NotFoundError):
        get_source(conn, "missing")


@pytest.mark.parametrize("url", ["https://feeds.example/list.txt\x00", "https://a.example/\nb"])
def test_custom_source_urls_cannot_contain_control_characters(
    conn: sqlite3.Connection, url: str
) -> None:
    with pytest.raises(ValueError, match="control characters"):
        add_custom_source(
            conn,
            source_id="custom-ctrl",
            name="Ctrl",
            url=url,
            fmt="plain",
            kind="ip",
            category="malicious",
        )


def test_new_custom_id_slugs_the_name_and_avoids_clashes(conn: sqlite3.Connection) -> None:
    assert new_custom_id(conn, "My Feed!") == "custom-my-feed"
    assert new_custom_id(conn, "!!!") == "custom-source"
    assert len(new_custom_id(conn, "x" * 200)) <= len("custom-") + 48
    add_custom_source(
        conn,
        source_id="custom-my-feed",
        name="My Feed",
        url="https://example.com/a.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
    )
    assert new_custom_id(conn, "my feed") == "custom-my-feed-2"


def test_create_custom_source_makes_an_id_and_leaves_it_disabled(
    conn: sqlite3.Connection,
) -> None:
    source = create_custom_source(
        conn,
        source_id=None,
        name="My Feed",
        url="https://example.com/a.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=False,
    )
    assert source.id == "custom-my-feed"
    assert source.custom
    assert not source.enabled
    assert source.category == "malicious"
    assert get_source(conn, "custom-my-feed") == source


def test_create_custom_source_enables_on_request_and_keeps_a_given_id(
    conn: sqlite3.Connection,
) -> None:
    source = create_custom_source(
        conn,
        source_id="custom-chosen",
        name="My Feed",
        url="https://example.com/a.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=True,
    )
    assert source.id == "custom-chosen"
    assert source.enabled
    assert source.disabled_reason is None


def test_create_custom_source_files_an_allowlist_as_infrastructure(
    conn: sqlite3.Connection,
) -> None:
    source = create_custom_source(
        conn,
        source_id=None,
        name="Partners",
        url="https://example.com/p.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
        role="allowlist",
        enabled=True,
    )
    assert source.role == "allowlist"
    assert source.category == "infrastructure"


def test_create_custom_source_writes_nothing_when_refused(conn: sqlite3.Connection) -> None:
    before = list_sources(conn)
    with pytest.raises(ValueError, match=CUSTOM_ID_SHAPE):
        create_custom_source(
            conn,
            source_id="not-custom",
            name="Bad",
            url="https://example.com/a.txt",
            fmt="plain",
            kind="ip",
            category="malicious",
            enabled=True,
        )
    assert list_sources(conn) == before


def test_create_custom_source_refuses_a_taken_id(conn: sqlite3.Connection) -> None:
    def create() -> object:
        return create_custom_source(
            conn,
            source_id="custom-twice",
            name="Twice",
            url="https://example.com/a.txt",
            fmt="plain",
            kind="ip",
            category="malicious",
            enabled=True,
        )

    create()
    with pytest.raises(AlreadyExistsError):
        create()


def test_custom_allowlist_source_feeds_the_allowlist(conn: sqlite3.Connection) -> None:
    source = add_custom_source(
        conn,
        source_id="custom-wl",
        name="My whitelist",
        url="https://example.com/wl.txt",
        fmt="plain",
        kind="ip",
        category="infrastructure",
        role="allowlist",
    )
    assert source.role == "allowlist"
    set_enabled(conn, "custom-wl", True)
    now = utcnow()
    apply_listing(
        conn, "custom-wl", {Indicator("45.9.20.1", "ip")}, now=now, etag=None, last_modified=None
    )
    assert [(e.value, e.origin) for e in builtin_entries(conn)] == [("45.9.20.1", "custom-wl")]


def test_enabling_needs_no_acknowledgement(conn: sqlite3.Connection) -> None:
    sync_catalog(conn, [NONCOMMERCIAL])
    assert set_enabled(conn, "nc-list", True).enabled
    with pytest.raises(NotFoundError):
        set_enabled(conn, "no-such-list", True)


@pytest.mark.parametrize("url", ["https://[broken/list.txt", "https:///no-host.txt"])
def test_custom_source_urls_must_parse(conn: sqlite3.Connection, url: str) -> None:
    with pytest.raises(ValueError, match="not a valid URL"):
        add_custom_source(
            conn,
            source_id="custom-bad-url",
            name="Bad URL",
            url=url,
            fmt="plain",
            kind="ip",
            category="malicious",
        )


def test_custom_sources_refuse_a_negative_csv_column(conn: sqlite3.Connection) -> None:
    definition = {
        "source_id": "custom-csv",
        "name": "Csv",
        "url": "https://example.com/x.csv",
        "fmt": "csv",
        "kind": "ip",
        "category": "malicious",
    }
    with pytest.raises(ValueError, match="CSV column"):
        add_custom_source(conn, **definition, csv_column=-1)  # type: ignore[arg-type]
    add_custom_source(conn, **definition, csv_column=2)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="CSV column"):
        update_custom_source(conn, **definition, csv_column=-1)  # type: ignore[arg-type]
    assert get_source(conn, "custom-csv").csv_column == 2


def test_changing_how_a_custom_source_parses_drops_its_http_validators(
    conn: sqlite3.Connection,
) -> None:
    def define(name: str, fmt: SourceFormat) -> None:
        update_custom_source(
            conn,
            source_id="custom-ours",
            name=name,
            url="https://example.com/x",
            fmt=fmt,
            kind="ip",
            category="malicious",
        )

    add_custom_source(
        conn,
        source_id="custom-ours",
        name="Ours",
        url="https://example.com/x",
        fmt="plain",
        kind="ip",
        category="malicious",
    )
    apply_listing(conn, "custom-ours", [], now=utcnow(), etag='"v1"', last_modified="Mon")
    define("Renamed", "plain")
    assert get_source(conn, "custom-ours").etag == '"v1"'  # a new name parses the same
    define("Renamed", "csv")
    source = get_source(conn, "custom-ours")
    assert (source.etag, source.last_modified) == (None, None)


def test_parse_definition_lists_every_parse_field_in_order() -> None:
    definition = ParseDefinition("https://f.example/x.json", "json", "ip", 2, ("a", "b"))
    assert definition.digest_parts() == ("https://f.example/x.json", "json", "ip", "2", "a", "b")
    assert definition.column_values() == ("https://f.example/x.json", "json", "ip", 2, '["a", "b"]')


@pytest.mark.parametrize(
    "change",
    [
        {"url": "https://example.com/y"},
        {"fmt": "csv"},
        {"kind": "domain"},
        {"csv_column": 1},
        {"json_keys": ("ip",)},
    ],
)
def test_any_parse_field_change_clears_the_validators(
    conn: sqlite3.Connection, change: dict[str, object]
) -> None:
    base: dict[str, object] = {
        "source_id": "custom-ours",
        "name": "Ours",
        "url": "https://example.com/x",
        "fmt": "plain",
        "kind": "ip",
        "category": "malicious",
    }
    add_custom_source(conn, **base)  # type: ignore[arg-type]
    apply_listing(conn, "custom-ours", [], now=utcnow(), etag='"v1"', last_modified="Mon")
    update_custom_source(conn, **{**base, **change})  # type: ignore[arg-type]
    source = get_source(conn, "custom-ours")
    assert (source.etag, source.last_modified) == (None, None)
    assert source.parse_definition == ParseDefinition(
        source.url, source.format, source.kind, source.csv_column, source.json_keys
    )


def test_parse_definition_of_reads_the_fields_by_name() -> None:
    entry = make_entry(url="https://f.example/x.csv", format="csv", kind="domain", csv_column=2)
    assert ParseDefinition.of(entry) == ParseDefinition(
        "https://f.example/x.csv", "csv", "domain", 2, ()
    )


def test_web_file_url_error_allows_files_under_imports(tmp_path: Path) -> None:
    imports = tmp_path / "imports"
    imports.mkdir()
    assert web_file_url_error(f"file://{imports}/list.txt", tmp_path) is None
    assert web_file_url_error(f"file://localhost{imports}/sub/list.txt", tmp_path) is None
    assert web_file_url_error("https://example.com/list.txt", tmp_path) is None


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "file://{imports}",
        "file://{imports}/../secret.txt",
        "file://{imports}/%2e%2e/secret.txt",
        "file://other-host{imports}/list.txt",
        "FILE:///etc/passwd",
    ],
)
def test_web_file_url_error_refuses_paths_outside_imports(tmp_path: Path, url: str) -> None:
    imports = tmp_path / "imports"
    imports.mkdir()
    refusal = web_file_url_error(url.format(imports=imports), tmp_path)
    assert refusal is not None
    assert str(imports.resolve()) in refusal


def test_web_file_url_error_follows_symlinks_out_of_imports(tmp_path: Path) -> None:
    imports = tmp_path / "imports"
    imports.mkdir()
    (imports / "escape.txt").symlink_to(tmp_path / "outside.txt")
    assert web_file_url_error(f"file://{imports}/escape.txt", tmp_path) is not None


def test_a_catalog_sync_that_changes_how_a_source_parses_clears_its_validators(
    conn: sqlite3.Connection,
) -> None:
    entry = make_entry(id="csv-list", format="csv", csv_column=0, default_enabled=True)
    sync_catalog(conn, [entry])
    apply_listing(conn, "csv-list", [], now=utcnow(), etag='"v1"', last_modified="Mon")
    sync_catalog(conn, [entry.model_copy(update={"name": "Renamed"})])
    assert get_source(conn, "csv-list").etag == '"v1"'  # a new name parses the same
    sync_catalog(conn, [entry.model_copy(update={"csv_column": 2})])
    source = get_source(conn, "csv-list")
    assert (source.etag, source.last_modified) == (None, None)
