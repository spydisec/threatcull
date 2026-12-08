# SPDX-License-Identifier: AGPL-3.0-only
"""Catalog updates between releases: revision, saved copy, sync without enabling."""

from __future__ import annotations

import io
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from tests.factories import dump_yaml
from threatcull import catalog_update
from threatcull.catalog import CatalogError, parse_catalog, shipped_catalog
from threatcull.catalog_update import (
    MAX_CATALOG_BYTES,
    UpdateReport,
    active_catalog,
    apply_update,
    download_catalog,
    read_catalog_file,
)
from threatcull.datadir import catalog_path
from threatcull.fetcher import FetchResult
from threatcull.source_key import SourceKey
from threatcull.store.sources import get_source, sync_catalog


def _source(source_id: str, **overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": source_id,
        "name": source_id.replace("-", " ").title(),
        "url": f"https://feeds.example/{source_id}.txt",
        "format": "plain",
        "kind": "ip",
        "category": "malicious",
        "licence_class": "permissive",
        "business_use": "allowed",
        "licence": "CC0",
        "licence_url": "https://feeds.example/licence",
        "refresh_minutes": 60,
    }
    entry.update(overrides)
    return entry


def _catalog(revision: int, *sources: dict[str, Any], **top: Any) -> str:
    return dump_yaml({"revision": revision, **top, "sources": list(sources)})


def _next_revision() -> int:
    return shipped_catalog().revision + 1


def _shipped_ids() -> list[str]:
    return [entry.id for entry in shipped_catalog().entries]


# --- parsing -------------------------------------------------------------------------


def test_the_shipped_catalog_has_a_revision() -> None:
    assert shipped_catalog().revision >= 1


def test_a_catalog_without_revision_counts_as_zero() -> None:
    assert parse_catalog(dump_yaml({"sources": [_source("a")]})).revision == 0


@pytest.mark.parametrize("revision", [-1, "2", 1.5, True])
def test_revision_must_be_a_whole_number(revision: object) -> None:
    with pytest.raises(CatalogError, match="whole number"):
        parse_catalog(dump_yaml({"revision": revision, "sources": []}))


def test_a_catalog_for_a_newer_threatcull_is_refused() -> None:
    with pytest.raises(CatalogError, match=r"needs ThreatCull 99\.0\.0 or newer"):
        parse_catalog(_catalog(5, _source("a"), requires="99.0.0"))
    assert parse_catalog(_catalog(5, _source("a"), requires="1.0")).requires == "1.0"


def test_yaml_aliases_and_broken_yaml_are_catalog_errors() -> None:
    with pytest.raises(CatalogError, match="aliases"):
        parse_catalog("a: &x [1]\nb: *x\nsources: []\n")
    with pytest.raises(CatalogError, match="not valid YAML"):
        parse_catalog("sources: [\n")
    with pytest.raises(CatalogError, match="nests too deeply"):
        parse_catalog("[" * 100_000)


def test_file_urls_are_refused_only_in_updates() -> None:
    text = _catalog(2, _source("local", url="file:///etc/passwd"))
    assert parse_catalog(text).entries[0].url == "file:///etc/passwd"
    with pytest.raises(CatalogError, match="file:// URLs: local"):
        parse_catalog(text, allow_file_urls=False)


# --- choosing the Catalog in use -----------------------------------------------------


def test_active_catalog_prefers_a_newer_saved_update(tmp_path: Path) -> None:
    assert active_catalog(tmp_path).origin == "shipped"
    catalog_path(tmp_path).write_text(_catalog(_next_revision(), _source("a")))
    active = active_catalog(tmp_path)
    assert (active.origin, [e.id for e in active.catalog.entries]) == ("updated", ["a"])


def test_a_release_with_a_newer_catalog_takes_over(tmp_path: Path) -> None:
    catalog_path(tmp_path).write_text(_catalog(shipped_catalog().revision, _source("a")))
    assert active_catalog(tmp_path).origin == "shipped"


def test_a_broken_saved_catalog_is_ignored(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    catalog_path(tmp_path).write_text("sources: [\n")
    assert active_catalog(tmp_path).origin == "shipped"
    assert "ignoring the saved Catalog" in caplog.text


# --- applying an update --------------------------------------------------------------


def test_update_adds_disabled_refreshes_and_removes(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    shipped = shipped_catalog()
    sync_catalog(conn, shipped.entries)
    kept, gone = shipped.entries[0], shipped.entries[1]
    assert get_source(conn, gone.id).enabled is gone.default_enabled
    renamed = {**kept.model_dump(mode="json"), "name": "Renamed"}
    others = [e.model_dump(mode="json") for e in shipped.entries[2:]]
    fresh = _source("fresh-list", default_enabled=True)
    text = _catalog(_next_revision(), renamed, *others, fresh)

    report = apply_update(conn, tmp_path, text)

    assert (report.added, report.changed, report.removed) == (
        ("fresh-list",),
        (kept.id,),
        (gone.id,),
    )
    assert get_source(conn, "fresh-list").enabled is False  # the operator decides
    assert get_source(conn, kept.id).name == "Renamed"
    assert get_source(conn, gone.id).enabled is False
    assert catalog_path(tmp_path).read_text() == text
    assert report.summary().endswith(
        "1 new Source (disabled), 1 updated, 1 no longer listed (disabled). "
        f"New: fresh-list. No longer listed: {gone.id}."
    )

    # A restart syncs the saved update, and still leaves the new Source to the operator.
    sync_catalog(conn, active_catalog(tmp_path).catalog.entries)
    assert get_source(conn, "fresh-list").enabled is False
    assert get_source(conn, kept.id).name == "Renamed"


def test_the_summary_names_at_most_five_sources_of_each_kind() -> None:
    added = tuple(f"new-{n}" for n in range(7))
    summary = UpdateReport(1, 2, added=added, removed=("gone-list",)).summary()
    assert "New: new-0, new-1, new-2, new-3, new-4 and 2 more." in summary
    assert "No longer listed: gone-list." in summary
    assert UpdateReport(1, 2, changed=("a",)).summary() == (
        "Catalog updated from revision 1 to 2: 0 new Sources (disabled), 1 updated, "
        "0 no longer listed (disabled)."
    )


def test_the_same_revision_is_up_to_date(conn: sqlite3.Connection, tmp_path: Path) -> None:
    report = apply_update(conn, tmp_path, _catalog(shipped_catalog().revision, _source("a")))
    assert report.up_to_date
    assert report.summary() == f"The Catalog is up to date (revision {report.revision})."
    assert not catalog_path(tmp_path).exists()


def test_an_older_catalog_is_refused(conn: sqlite3.Connection, tmp_path: Path) -> None:
    catalog_path(tmp_path).write_text(_catalog(_next_revision() + 1, _source("a")))
    with pytest.raises(CatalogError, match="older than the one in use"):
        apply_update(conn, tmp_path, _catalog(_next_revision(), _source("b")))


def test_a_refused_update_changes_nothing(conn: sqlite3.Connection, tmp_path: Path) -> None:
    sync_catalog(conn, shipped_catalog().entries)
    text = _catalog(_next_revision(), _source("local", url="file:///etc/passwd"))
    with pytest.raises(CatalogError):
        apply_update(conn, tmp_path, text)
    assert not catalog_path(tmp_path).exists()
    ids = [row[0] for row in conn.execute("SELECT id FROM sources ORDER BY id")]
    assert ids == sorted(_shipped_ids())


def test_an_oversized_update_is_refused(conn: sqlite3.Connection, tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="at most"):
        apply_update(conn, tmp_path, "#" * (MAX_CATALOG_BYTES + 1))


# --- downloading ---------------------------------------------------------------------


def test_download_uses_https_only() -> None:
    with pytest.raises(CatalogError, match="https"):
        download_catalog("http://feeds.example/catalog.yaml")


def test_download_returns_the_body() -> None:
    urls: list[str] = []

    def fetch(
        url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        urls.append(url)
        return FetchResult("ok", "revision: 9\n")

    assert download_catalog("https://feeds.example/c.yaml", fetcher=fetch) == "revision: 9\n"
    assert urls == ["https://feeds.example/c.yaml"]


def test_download_closes_the_result() -> None:
    closed: list[bool] = []

    class Result(FetchResult):
        def close(self) -> None:
            closed.append(True)

    def fetch(
        url: str, *, etag: str | None, last_modified: str | None, key: SourceKey | None = None
    ) -> FetchResult:
        return Result("not_modified", "")

    with pytest.raises(CatalogError, match="returned no Catalog"):
        download_catalog("https://feeds.example/c.yaml", fetcher=fetch)
    assert closed == [True]


def test_a_catalog_file_is_read_without_its_byte_order_mark() -> None:
    assert read_catalog_file(io.BytesIO(b"\xef\xbb\xbfrevision: 9\n")) == "revision: 9\n"


def test_a_catalog_file_over_the_limit_is_refused_before_the_mark_is_stripped() -> None:
    # Without its 3-byte mark the text would fit; the raw file still does not.
    data = b"\xef\xbb\xbf" + b"#" * (MAX_CATALOG_BYTES - 2)
    with pytest.raises(CatalogError, match="at most"):
        read_catalog_file(io.BytesIO(data))


def test_a_saved_update_reaches_the_disk_before_and_after_the_rename(
    conn: sqlite3.Connection, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = catalog_path(tmp_path)
    events: list[tuple[str, bool]] = []
    real_fsync = os.fsync

    def fsync(fd: int) -> None:
        events.append(("fsync", target.exists()))
        real_fsync(fd)

    def sync_directory(path: Path) -> None:
        assert path == tmp_path
        events.append(("sync_directory", target.exists()))

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(catalog_update, "sync_directory", sync_directory)
    text = _catalog(_next_revision(), _source("a"))

    apply_update(conn, tmp_path, text)

    # The file is synced while catalog.yaml does not exist yet, the directory after the rename.
    assert events == [("fsync", False), ("sync_directory", True)]
    assert target.read_text() == text
    assert not list(tmp_path.glob(".catalog.*.tmp"))
