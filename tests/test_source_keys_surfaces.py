# SPDX-License-Identifier: AGPL-3.0-only
"""Keys for custom Sources (#116) in the Outputs, the configuration file and the CLI."""

from __future__ import annotations

import io
import sqlite3
from pathlib import Path

import httpx
import pytest
import yaml

from threatcull.cli import main
from threatcull.clock import utcnow
from threatcull.compiling import compile_outputs
from threatcull.fetcher import HttpFetcher
from threatcull.fetching import fetch_source
from threatcull.source_key import SourceKey, make_key
from threatcull.store.config import ConfigError, apply_config, dump_config, parse_config
from threatcull.store.db import open_database
from threatcull.store.outputs import OutputSpec, create_output
from threatcull.store.source_keys import NEEDS_KEY_REASON, get_source_key, set_source_key
from threatcull.store.sources import create_custom_source, get_source

SECRET = "s3cr3t-key-0123456789abcdef"  # noqa: S105 (a test key)
URL = "https://feeds.example/list.txt"


def _keyed(conn: sqlite3.Connection, key: SourceKey | None = None) -> str:
    create_custom_source(
        conn,
        source_id="custom-keyed",
        name="Keyed feed",
        url=URL,
        fmt="plain",
        kind="ip",
        category="malicious",
        enabled=True,
    )
    set_source_key(conn, "custom-keyed", key or make_key("query", "key", SECRET), now=utcnow())
    return "custom-keyed"


# ---- Outputs -------------------------------------------------------------------------------


def test_outputs_never_carry_the_key(conn: sqlite3.Connection, tmp_path: Path) -> None:
    source_id = _keyed(conn)
    create_output(conn, OutputSpec("ips", "ip", frozenset({"malicious"}), "low", None, "plain"))
    seen: list[httpx.Request] = []

    def serve(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="45.9.20.1\n45.9.20.2\n")

    fetcher = HttpFetcher(httpx.Client(transport=httpx.MockTransport(serve)), retry_delays=())
    assert fetch_source(conn, get_source(conn, source_id), fetcher, now=utcnow()).status == "ok"
    assert seen[0].url.params["key"] == SECRET
    out = tmp_path / "out"
    out.mkdir()
    assert compile_outputs(conn, out, now=utcnow()).status == "ok"
    published = (out / "ips.txt").read_text()
    assert f"Keyed feed | {URL}" in published
    assert SECRET not in published


# ---- configuration export and import -------------------------------------------------------


def test_export_names_how_the_key_is_sent_and_leaves_the_key_out(
    conn: sqlite3.Connection,
) -> None:
    _keyed(conn, make_key("header", "Auth-Key", SECRET))
    text = dump_config(conn, now=utcnow())
    assert SECRET not in text
    (custom,) = yaml.safe_load(text)["custom_sources"]
    assert custom["key"] == {"send_as": "header", "name": "Auth-Key"}
    assert custom["url"] == URL
    assert "no Source keys" in text


def test_import_keeps_an_existing_key(conn: sqlite3.Connection) -> None:
    _keyed(conn, make_key("header", "Auth-Key", SECRET))
    doc = parse_config(dump_config(conn, now=utcnow()).encode())
    result = apply_config(conn, doc, now=utcnow())
    assert get_source_key(conn, "custom-keyed") == SourceKey("header", "Auth-Key", SECRET)
    assert get_source(conn, "custom-keyed").enabled is True
    assert not any("needs its key" in line for line in result.skipped)


def test_import_of_a_source_that_needs_a_key_leaves_it_disabled_until_one_is_added(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    _keyed(conn)
    text = dump_config(conn, now=utcnow()).encode()
    (tmp_path / "other").mkdir()
    fresh = open_database(tmp_path / "other")
    try:
        result = apply_config(fresh, parse_config(text), now=utcnow())
        source = get_source(fresh, "custom-keyed")
        assert source.enabled is False
        assert source.disabled_reason == NEEDS_KEY_REASON
        assert get_source_key(fresh, "custom-keyed") is None
        assert any("custom-keyed needs its key (query key)" in line for line in result.skipped)
        set_source_key(fresh, "custom-keyed", make_key("query", "key", SECRET), now=utcnow())
        assert get_source(fresh, "custom-keyed").disabled_reason is None
    finally:
        fresh.close()


def test_a_configuration_file_cannot_carry_a_key() -> None:
    text = (
        "threatcull_config: 1\n"
        "custom_sources:\n"
        "  - {id: custom-x, name: X, url: 'https://x.example/l', format: plain, kind: ip,\n"
        "     category: malicious, key: {send_as: header, name: Auth-Key, secret: abc}}\n"
    )
    with pytest.raises(ConfigError, match="secret"):
        parse_config(text.encode())


# ---- CLI ---------------------------------------------------------------------------------


def _cli(tmp_path: Path, *argv: str) -> int:
    return main(["--data-dir", str(tmp_path), *argv])


def test_cli_adds_a_custom_source_with_a_key_from_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(SECRET + "\nignored\n"))
    code = _cli(
        tmp_path,
        "sources",
        "add-custom",
        "--name",
        "Keyed",
        "--url",
        URL,
        "--kind",
        "ip",
        "--key-header",
        "Auth-Key",
        "--key-stdin",
    )
    assert code == 0
    conn = open_database(tmp_path)
    try:
        assert get_source_key(conn, "custom-keyed") == SourceKey("header", "Auth-Key", SECRET)
    finally:
        conn.close()
    assert _cli(tmp_path, "sources", "list") == 0
    out = capsys.readouterr().out
    assert "[key: header Auth-Key]" in out
    assert SECRET not in out


def test_cli_sets_replaces_and_removes_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        _cli(tmp_path, "sources", "add-custom", "--name", "Keyed", "--url", URL, "--kind", "ip")
        == 0
    )
    monkeypatch.setattr("getpass.getpass", lambda prompt="": SECRET)
    assert _cli(tmp_path, "sources", "set-key", "custom-keyed", "--query", "apikey") == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("second-key\n"))
    assert (
        _cli(tmp_path, "sources", "set-key", "custom-keyed", "--header", "Auth-Key", "--key-stdin")
        == 0
    )
    conn = open_database(tmp_path)
    try:
        assert get_source_key(conn, "custom-keyed") == SourceKey("header", "Auth-Key", "second-key")
    finally:
        conn.close()
    assert _cli(tmp_path, "sources", "remove-key", "custom-keyed") == 0
    assert _cli(tmp_path, "sources", "remove-key", "custom-keyed") == 1
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err
    assert "second-key" not in out.out + out.err


def test_cli_has_no_flag_that_takes_the_key_itself(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        _cli(tmp_path, "sources", "set-key", "custom-keyed", "--header", "Auth-Key", "--key", "x")


def test_cli_refuses_a_bad_header_without_echoing_the_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        _cli(tmp_path, "sources", "add-custom", "--name", "Keyed", "--url", URL, "--kind", "ip")
        == 0
    )
    monkeypatch.setattr("sys.stdin", io.StringIO(SECRET + "\n"))
    code = _cli(tmp_path, "sources", "set-key", "custom-keyed", "--header", "Host", "--key-stdin")
    assert code == 1
    err = capsys.readouterr().err
    assert "does not send a key in the Host header" in err
    assert SECRET not in err


def test_an_export_keeps_how_a_still_missing_key_is_sent(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    # #224: an import marks a Source as needing its key; exporting that install again
    # must still say how the key is sent, so the next import asks for it too.
    _keyed(conn)
    first = dump_config(conn, now=utcnow()).encode()
    (tmp_path / "second").mkdir()
    second = open_database(tmp_path / "second")
    (tmp_path / "third").mkdir()
    third = open_database(tmp_path / "third")
    try:
        apply_config(second, parse_config(first), now=utcnow())
        again = dump_config(second, now=utcnow())
        custom = yaml.safe_load(again)["custom_sources"][0]
        assert custom["key"] == {"send_as": "query", "name": "key"}
        result = apply_config(third, parse_config(again.encode()), now=utcnow())
        assert get_source(third, "custom-keyed").disabled_reason == NEEDS_KEY_REASON
        assert any("custom-keyed needs its key (query key)" in line for line in result.skipped)
    finally:
        second.close()
        third.close()


def test_an_import_without_a_key_entry_forgets_a_wanted_key(
    conn: sqlite3.Connection, tmp_path: Path
) -> None:
    _keyed(conn)
    text = dump_config(conn, now=utcnow())
    (tmp_path / "other").mkdir()
    fresh = open_database(tmp_path / "other")
    try:
        apply_config(fresh, parse_config(text.encode()), now=utcnow())
        data = yaml.safe_load(text)
        del data["custom_sources"][0]["key"]
        apply_config(fresh, parse_config(yaml.safe_dump(data).encode()), now=utcnow())
        assert "key" not in yaml.safe_load(dump_config(fresh, now=utcnow()))["custom_sources"][0]
    finally:
        fresh.close()


def test_adding_the_key_replaces_the_wanted_one(conn: sqlite3.Connection, tmp_path: Path) -> None:
    _keyed(conn)
    text = dump_config(conn, now=utcnow()).encode()
    (tmp_path / "other").mkdir()
    fresh = open_database(tmp_path / "other")
    try:
        apply_config(fresh, parse_config(text), now=utcnow())
        set_source_key(fresh, "custom-keyed", make_key("header", "Auth-Key", SECRET), now=utcnow())
        custom = yaml.safe_load(dump_config(fresh, now=utcnow()))["custom_sources"][0]
        assert custom["key"] == {"send_as": "header", "name": "Auth-Key"}
    finally:
        fresh.close()
