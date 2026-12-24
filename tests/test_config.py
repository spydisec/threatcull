# SPDX-License-Identifier: AGPL-3.0-only
"""Configuration export and import (YAML): settings, Source choices, lists, Outputs."""

import hashlib
import io
import sqlite3
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import yaml

from tests.factories import make_entry
from threatcull.cli import main
from threatcull.clock import ts, utcnow
from threatcull.store.allowlist import add_entry, operator_entries
from threatcull.store.api_tokens import create_api_token, verify_api_token
from threatcull.store.config import (
    CONFIG_VERSION,
    MAX_CONFIG_BYTES,
    ConfigError,
    ImportResult,
    apply_config,
    dump_config,
    export_config,
    parse_config,
)
from threatcull.store.db import connect as open_database
from threatcull.store.outputs import (
    OutputSpec,
    create_output,
    ensure_default_outputs,
    feed_token_hashes,
    get_output,
    list_outputs,
    record_published,
    rotate_token,
    update_output,
    verify_token,
)
from threatcull.store.settings import INT_BOUNDS, Settings, load_settings
from threatcull.store.source_pairs import PairQuestion, answer_pair, list_pairs
from threatcull.store.sources import add_custom_source, set_enabled, sync_catalog
from threatcull.store.users import create_user

_OPENED: list[sqlite3.Connection] = []


def connect(path: Path) -> sqlite3.Connection:
    """Open a second database; ``_close_opened`` closes it when the test ends."""
    conn = open_database(path)
    _OPENED.append(conn)
    return conn


@pytest.fixture(autouse=True)
def _close_opened() -> Iterator[None]:
    yield
    while _OPENED:
        _OPENED.pop().close()


def _seed(conn: sqlite3.Connection, now: datetime) -> dict[str, str]:
    """A small install: two Catalog Sources (one disabled), a custom Source, lists, Outputs."""
    sync_catalog(
        conn,
        [
            make_entry(id="cat-a", default_enabled=True),
            make_entry(id="cat-b", default_enabled=True),
        ],
    )
    set_enabled(conn, "cat-b", False)
    add_custom_source(
        conn,
        source_id="custom-mine",
        name="My feed",
        url="https://feeds.example/mine.txt",
        fmt="plain",
        kind="domain",
        category="phishing",
    )
    add_entry(conn, "pay.example.com", "payment provider", now=now)
    add_entry(conn, "8.8.8.8", "dns", now=now)
    add_entry(conn, "45.9.20.1", "office", mine=True, now=now)
    tokens = {
        "zz-ips": create_output(
            conn, OutputSpec("zz-ips", "ip", frozenset({"malicious"}), "high", 500, "csv")
        ),
        "aa-domains": create_output(
            conn,
            OutputSpec("aa-domains", "domain", frozenset({"phishing", "spam"}), "low", None, "rpz"),
        ),
    }
    return tokens


def test_export_has_every_section_in_order_with_database_values(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _seed(conn, now)
    doc = export_config(conn, now=now)
    assert list(doc) == [
        "threatcull_config",
        "exported_at",
        "settings",
        "catalog_sources",
        "custom_sources",
        "source_pairs",
        "allowlist",
        "outputs",
        "api_tokens",
    ]
    assert doc["threatcull_config"] == CONFIG_VERSION == 1
    assert doc["settings"]["stale_after_hours"] == 72
    assert doc["catalog_sources"] == {"cat-a": True, "cat-b": False}
    assert doc["custom_sources"] == [
        {
            "id": "custom-mine",
            "name": "My feed",
            "url": "https://feeds.example/mine.txt",
            "role": "blocklist",
            "format": "plain",
            "kind": "domain",
            "category": "phishing",
            "csv_column": 0,
            "json_keys": [],
            "enabled": False,  # custom Sources start disabled
        }
    ]
    assert doc["allowlist"] == [
        {"value": "45.9.20.1", "note": "office", "mine": True},
        {"value": "8.8.8.8", "note": "dns", "mine": False},
        {"value": "pay.example.com", "note": "payment provider", "mine": False},
    ]
    assert [o["name"] for o in doc["outputs"]] == ["aa-domains", "zz-ips"]
    assert doc["outputs"][0] == {
        "name": "aa-domains",
        "kind": "domain",
        "categories": ["phishing", "spam"],
        "min_tier": "low",
        "max_entries": None,
        "min_lists": None,
        "format": "rpz",
        "feed_token_hash": feed_token_hashes(conn)["aa-domains"],
    }


def test_export_carries_token_hashes_never_raw_tokens(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    feed_tokens = _seed(conn, now)
    create_user(conn, "admin", "correct horse battery staple", now=now)
    api_token = create_api_token(conn, "script", "admin", now=now)
    rotated = rotate_token(conn, "zz-ips")
    password_hashes = [row[0] for row in conn.execute("SELECT password_hash FROM users")]
    secret = (tmp_path / "secret.key").read_bytes() if (tmp_path / "secret.key").exists() else b""

    text = dump_config(conn, now=now)

    for forbidden in [*feed_tokens.values(), rotated, api_token, *password_hashes, "$argon2"]:
        assert forbidden not in text
    if secret:
        assert secret.hex() not in text
    parsed = yaml.safe_load(text)
    assert not {"password", "password_hash", "token", "feed_token"} & _all_keys(parsed)
    hashes = feed_token_hashes(conn)
    assert {o["name"]: o["feed_token_hash"] for o in parsed["outputs"]} == hashes
    assert hashes["zz-ips"] == hashlib.sha256(rotated.encode()).hexdigest()
    assert parsed["api_tokens"] == [
        {
            "name": "script",
            "user": "admin",
            "token_hash": hashlib.sha256(api_token.encode()).hexdigest(),
            "created_at": ts(now),
        }
    ]
    assert "no raw tokens" in text.splitlines()[1]


def _all_keys(node: object) -> set[str]:
    if isinstance(node, dict):
        return set(node) | {k for value in node.values() for k in _all_keys(value)}
    if isinstance(node, list):
        return {k for item in node for k in _all_keys(item)}
    return set()


def test_two_exports_of_the_same_state_differ_only_in_exported_at(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _seed(conn, now)
    first = dump_config(conn, now=now).splitlines()
    second = dump_config(conn, now=now + timedelta(hours=1)).splitlines()
    differing = [a for a, b in zip(first, second, strict=True) if a != b]
    assert len(differing) == 1
    assert differing[0].startswith("exported_at:")
    assert first[0].startswith("# ThreatCull configuration")


def test_cli_export_writes_a_private_file_or_prints_to_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = ["--data-dir", str(tmp_path / "data")]
    target = tmp_path / "backup.yaml"
    assert main([*data, "config", "export", "-o", str(target)]) == 0
    assert target.stat().st_mode & 0o777 == 0o600
    assert yaml.safe_load(target.read_text())["threatcull_config"] == 1
    capsys.readouterr()
    assert main([*data, "config", "export"]) == 0
    assert yaml.safe_load(capsys.readouterr().out)["threatcull_config"] == 1


# ---- import -------------------------------------------------------------------------


def _fresh(tmp_path: Path, name: str) -> sqlite3.Connection:
    conn = connect(tmp_path / f"{name}.db")
    sync_catalog(
        conn,
        [
            make_entry(id="cat-a", default_enabled=True),
            make_entry(id="cat-b", default_enabled=True),
        ],
    )
    return conn


def _without_exported_at(text: str) -> list[str]:
    """Without exported_at and the hashes: a plain import gives new Outputs new tokens."""
    return [
        line
        for line in text.splitlines()
        if not line.startswith("exported_at:") and "feed_token_hash:" not in line
    ]


def test_import_round_trips_an_export_into_a_fresh_install(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    _seed(conn, now)
    exported = dump_config(conn, now=now)
    other = _fresh(tmp_path, "other")
    try:
        result = apply_config(other, parse_config(exported.encode()), now=now)
        assert sorted(result.new_feed_tokens) == ["aa-domains", "zz-ips"]
        assert result.skipped == []
        assert _without_exported_at(dump_config(other, now=now)) == _without_exported_at(exported)
    finally:
        other.close()


def test_import_merges_lists_and_keeps_existing_notes(
    conn: sqlite3.Connection, now: datetime
) -> None:
    add_entry(conn, "pay.example.com", "keep", now=now)
    doc = parse_config(
        b"threatcull_config: 1\n"
        b"allowlist:\n"
        b"  - {value: pay.example.com, note: other}\n"
        b"  - {value: cdn.example.net, note: cdn}\n"
    )
    apply_config(conn, doc, now=now)
    notes = {e["value"]: e["note"] for e in export_config(conn, now=now)["allowlist"]}
    assert notes == {"pay.example.com": "keep", "cdn.example.net": "cdn"}


def test_import_skips_what_it_cannot_apply_and_applies_the_rest(
    conn: sqlite3.Connection, now: datetime
) -> None:
    sync_catalog(conn, [make_entry(id="cat-a", default_enabled=True)])
    create_output(conn, OutputSpec("ips", "ip", frozenset({"malicious"}), "high", None, "plain"))
    doc = parse_config(
        b"threatcull_config: 1\n"
        b"catalog_sources: {cat-a: false, gone-feed: true}\n"
        b"custom_sources:\n"
        b"  - {id: cat-a, name: Clash, url: 'https://x.example/l.txt', format: plain,\n"
        b"     kind: ip, category: malicious, business_use: unknown, csv_column: 0,\n"
        b"     json_keys: [], enabled: true}\n"
        b"allowlist:\n"
        b"  - {value: not a value, note: ''}\n"
        b"  - {value: 8.8.8.8, note: dns}\n"
        b"outputs:\n"
        b"  - {name: ips, kind: ip, categories: [malicious], min_tier: low, max_entries: null,\n"
        b"     format: plain}\n"
    )
    result = apply_config(conn, doc, now=now)
    skipped = "\n".join(result.skipped)
    assert "gone-feed: not in this Catalog" in skipped
    assert "cat-a: id belongs to a Catalog Source" in skipped
    assert "not a value" in skipped
    assert "ips: exists with a different definition" in skipped
    assert "Outputs page" not in skipped  # that page cannot edit an Output
    assert "Restore Feed Tokens" in skipped
    exported = export_config(conn, now=now)
    assert exported["catalog_sources"] == {"cat-a": False}
    assert exported["allowlist"] == [{"value": "8.8.8.8", "note": "dns", "mine": False}]


def test_import_updates_an_existing_custom_source(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    doc = parse_config(
        b"threatcull_config: 1\n"
        b"custom_sources:\n"
        b"  - {id: custom-mine, name: Renamed, url: 'https://feeds.example/new.txt',\n"
        b"     format: plain, kind: domain, category: spam, business_use: allowed,\n"
        b"     csv_column: 0, json_keys: [], enabled: true}\n"
    )
    apply_config(conn, doc, now=now)
    (mine,) = export_config(conn, now=now)["custom_sources"]
    assert (mine["name"], mine["url"], mine["category"], mine["enabled"]) == (
        "Renamed",
        "https://feeds.example/new.txt",
        "spam",
        True,
    )


def test_a_1x_file_with_business_use_still_imports(conn: sqlite3.Connection, now: datetime) -> None:
    sync_catalog(conn, [make_entry(id="any-list")])
    result = apply_config(
        conn,
        parse_config(
            b"threatcull_config: 1\n"
            b"catalog_sources: {any-list: true}\n"
            b"custom_sources:\n"
            b"  - {id: custom-old, name: Old, url: 'https://feeds.example/old.txt',\n"
            b"     format: plain, kind: ip, category: malicious, business_use: forbidden}\n"
        ),
        now=now,
    )
    assert result.applied == ["enabled Source any-list", "added custom Source custom-old"]
    (custom,) = export_config(conn, now=now)["custom_sources"]
    assert "business_use" not in custom


def test_a_web_import_confines_file_urls(conn: sqlite3.Connection, now: datetime) -> None:
    doc = parse_config(
        b"threatcull_config: 1\n"
        b"custom_sources:\n"
        b"  - {id: custom-local, name: Local, url: 'file:///etc/passwd', format: plain,\n"
        b"     kind: ip, category: malicious, business_use: unknown, csv_column: 0,\n"
        b"     json_keys: [], enabled: false}\n"
    )
    result = apply_config(conn, doc, now=now, url_check=lambda url: "outside imports")
    assert any("custom-local: outside imports" in line for line in result.skipped)
    assert export_config(conn, now=now)["custom_sources"] == []


ALIAS_BOMB = b"threatcull_config: 1\n" + b"\n".join(
    [b'a0: &a0 ["x", "x"]'] + [f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]".encode() for i in range(1, 12)]
)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"threatcull_config: 2\n", "threatcull_config"),
        (b"threatcull_config: 1\nsurprise: true\n", "surprise"),
        (b"threatcull_config: 1\nsettings: {tier_high: 1, tier_medium: 2}\n", "tier"),
        (b"#" * (MAX_CONFIG_BYTES + 1), "larger than 1 MiB"),
        (b"\xff\xfe\x00", "not UTF-8"),
        (ALIAS_BOMB, "aliases"),
        (b'!!python/object/apply:os.system ["true"]\n', "not a valid"),
        (b"- a list\n", "mapping"),
        (b"threatcull_config: 1\noutputs:\n  - {name: x, kind: ip}\n", "outputs"),
    ],
    ids=[
        "version",
        "unknown-key",
        "bad-settings",
        "too-large",
        "not-utf8",
        "alias-bomb",
        "python-tag",
        "top-level-list",
        "missing-fields",
    ],
)
def test_a_refused_file_changes_nothing(
    conn: sqlite3.Connection, now: datetime, data: bytes, message: str
) -> None:
    _seed(conn, now)
    before = dump_config(conn, now=now)
    with pytest.raises(ConfigError, match=message):
        apply_config(conn, parse_config(data), now=now)
    assert dump_config(conn, now=now) == before


def test_cli_import_prints_what_it_did_from_a_file_or_stdin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    source = ["--data-dir", str(tmp_path / "a")]
    target = ["--data-dir", str(tmp_path / "b")]
    backup = tmp_path / "backup.yaml"
    assert main([*source, "allow", "add", "8.8.8.8", "--note", "dns"]) == 0
    assert main([*source, "config", "export", "-o", str(backup)]) == 0
    assert main([*target, "outputs", "list"]) == 0  # fresh install with default Outputs
    capsys.readouterr()

    assert main([*target, "config", "import", str(backup)]) == 0
    out = capsys.readouterr().out
    assert "added Allowlist entry 8.8.8.8" in out

    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(backup.read_bytes())))
    assert main([*target, "config", "import", "-"]) == 0
    assert "added Allowlist entry" not in capsys.readouterr().out  # already there now


def test_cli_import_of_a_refused_file_exits_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("threatcull_config: 9\n")
    assert main(["--data-dir", str(tmp_path / "d"), "config", "import", str(bad)]) == 1
    assert "threatcull_config" in capsys.readouterr().err


# ---- final review fixes ------------------------------------------------------------------


def test_deeply_nested_yaml_is_refused_not_a_crash(conn: sqlite3.Connection, now: datetime) -> None:
    _seed(conn, now)
    before = dump_config(conn, now=now)
    with pytest.raises(ConfigError, match="nests too deeply"):
        parse_config(b"threatcull_config: 1\nsettings: " + b"[" * 200_000)
    assert dump_config(conn, now=now) == before


def test_a_name_listed_twice_in_the_file_is_skipped_not_a_crash(
    conn: sqlite3.Connection, now: datetime
) -> None:
    output = (
        b"  - {name: twice, kind: ip, categories: [malicious], min_tier: high,\n"
        b"     max_entries: null, format: plain}\n"
    )
    custom = (
        b"  - {id: custom-twice, name: T, url: 'https://t.example/l.txt', format: plain,\n"
        b"     kind: ip, category: malicious}\n"
    )
    doc = parse_config(
        b"threatcull_config: 1\noutputs:\n" + output * 2 + b"custom_sources:\n" + custom * 2
    )
    result = apply_config(conn, doc, now=now)
    assert list(result.new_feed_tokens) == ["twice"]
    assert "skipped Output twice: listed twice in the file" in result.skipped
    assert "skipped custom Source custom-twice: listed twice in the file" in result.skipped


@pytest.mark.parametrize(
    "setting",
    [
        "retention_days: 1000000",
        "active_window_days: 0",
        "stale_after_hours: 10000000",
        "tier_high: 1000",
        "frozen_after_days: 0",
        "frozen_after_days: 3651",
    ],
)
def test_an_out_of_range_setting_is_refused(
    conn: sqlite3.Connection, now: datetime, setting: str
) -> None:
    with pytest.raises(ConfigError, match="settings"):
        apply_config(
            conn, parse_config(f"threatcull_config: 1\nsettings: {{{setting}}}\n".encode()), now=now
        )


@pytest.mark.parametrize("name", sorted(INT_BOUNDS))
def test_the_import_and_settings_share_each_bound(
    conn: sqlite3.Connection, now: datetime, name: str
) -> None:
    low, high = INT_BOUNDS[name]
    for value in (low - 1, high + 1):
        with pytest.raises(ValueError, match="setting"):
            Settings(**{name: value})
        with pytest.raises(ConfigError, match=f"settings.{name}"):
            parse_config(f"threatcull_config: 1\nsettings: {{{name}: {value}}}\n".encode())
    for value in (low, high):
        doc = parse_config(f"threatcull_config: 1\nsettings: {{{name}: {value}}}\n".encode())
        assert doc.settings is not None
        assert doc.settings.model_dump(exclude_none=True) == {name: value}


# ---- issue #15 ---------------------------------------------------------------------------


def test_a_yaml_syntax_error_is_one_line_with_the_line_number() -> None:
    with pytest.raises(ConfigError) as caught:
        parse_config(b"threatcull_config: 1\nsettings: {tier_high: [3,\n")
    message = str(caught.value)
    assert "\n" not in message
    assert "line " in message


def test_cli_import_reads_at_most_the_size_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stream = io.BytesIO(b"#" * (5 * MAX_CONFIG_BYTES))
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(stream))
    assert main(["--data-dir", str(tmp_path / "d"), "config", "import", "-"]) == 1
    assert "larger than 1 MiB" in capsys.readouterr().err
    assert stream.tell() <= MAX_CONFIG_BYTES + 1


def test_a_pre_v1_1_home_network_section_imports_as_my_network(
    conn: sqlite3.Connection, now: datetime
) -> None:
    doc = parse_config(
        b"threatcull_config: 1\n"
        b"allowlist:\n  - {value: 45.9.20.1, note: office}\n"
        b"home_network:\n"
        b"  - {value: 45.9.20.1, note: office, origin: manual}\n"
        b"  - {value: shop.example.com, note: shop, origin: auto}\n"
    )
    result = apply_config(conn, doc, now=now)
    assert "added My network entry shop.example.com" in result.applied
    assert export_config(conn, now=now)["allowlist"] == [
        {"value": "45.9.20.1", "note": "office", "mine": True},
        {"value": "shop.example.com", "note": "shop", "mine": True},
    ]


def test_custom_allowlist_source_round_trips(conn: sqlite3.Connection, now: datetime) -> None:
    apply_config(
        conn,
        parse_config(
            b"threatcull_config: 1\n"
            b"custom_sources:\n"
            b"  - {id: custom-wl, name: WL, url: 'https://feeds.example/wl.txt', role: allowlist,\n"
            b"     format: plain, kind: ip, category: infrastructure, enabled: true}\n"
        ),
        now=now,
    )
    (wl,) = export_config(conn, now=now)["custom_sources"]
    assert (wl["role"], wl["enabled"]) == ("allowlist", True)


def test_frozen_after_days_imports(conn: sqlite3.Connection, now: datetime) -> None:
    apply_config(
        conn, parse_config(b"threatcull_config: 1\nsettings: {frozen_after_days: 90}\n"), now=now
    )
    assert load_settings(conn).frozen_after_days == 90


# ---- token restore -----------------------------------------------------------------------


def _fresh_defaults(tmp_path: Path, name: str) -> sqlite3.Connection:
    other = connect(tmp_path / f"{name}.db")
    ensure_default_outputs(other)
    return other


def _import(target: sqlite3.Connection, text: str, now: datetime, *, restore: bool) -> ImportResult:
    return apply_config(
        target,
        parse_config(text.encode()),
        now=now,
        restore_tokens=restore,
        restore_api_tokens=restore,
    )


def test_import_without_restore_ignores_hashes(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    ensure_default_outputs(conn)
    rotate_token(conn, "ip-high")
    create_user(conn, "admin", "correct horse battery staple", now=now)
    create_api_token(conn, "script", "admin", now=now)
    text = dump_config(conn, now=now)
    target = _fresh_defaults(tmp_path, "b")
    create_user(target, "admin", "correct horse battery staple", now=now)
    before = feed_token_hashes(target)

    result = _import(target, text, now, restore=False)

    assert feed_token_hashes(target) == before
    assert result.restored == []
    assert export_api_tokens_names(target) == []


def export_api_tokens_names(conn: sqlite3.Connection) -> list[str]:
    return [row[0] for row in conn.execute("SELECT name FROM api_tokens")]


def test_restore_tokens_keeps_old_feed_urls(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    ensure_default_outputs(conn)
    raw = rotate_token(conn, "ip-high")
    text = dump_config(conn, now=now)
    target = _fresh_defaults(tmp_path, "b")
    assert not verify_token(target, "ip-high", raw)

    result = _import(target, text, now, restore=True)

    assert verify_token(target, "ip-high", raw)
    assert "restored Feed Token for Output ip-high" in result.restored
    assert result.new_feed_tokens == {}


def test_restore_tokens_updates_a_differing_output_definition(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    ensure_default_outputs(conn)
    update_output(conn, OutputSpec("ip-high", "ip", frozenset({"c2"}), "low", 10, "csv"))
    raw = rotate_token(conn, "ip-high")
    text = dump_config(conn, now=now)
    target = _fresh_defaults(tmp_path, "b")

    plain = _import(_fresh_defaults(tmp_path, "c"), text, now, restore=False)
    assert any("skipped Output ip-high" in line for line in plain.skipped)
    result = _import(target, text, now, restore=True)

    out = {o.name: o for o in list_outputs(target)}["ip-high"]
    assert (out.categories, out.min_tier, out.max_entries, out.format) == (
        frozenset({"c2"}),
        "low",
        10,
        "csv",
    )
    assert verify_token(target, "ip-high", raw)
    assert "restored Output ip-high from the file" in result.applied
    assert not any("skipped Output ip-high" in line for line in result.skipped)


def _min_lists(conn: sqlite3.Connection, name: str) -> int | None:
    return {o.name: o.min_lists for o in list_outputs(conn)}[name]


def test_min_lists_survives_export_and_import(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    create_output(
        conn,
        OutputSpec("strict", "ip", frozenset({"malicious"}), "high", None, "plain", min_lists=5),
    )
    text = dump_config(conn, now=now)
    assert "min_lists: 5" in text

    target = _fresh(tmp_path, "b")
    _import(target, text, now, restore=False)
    assert _min_lists(target, "strict") == 5

    older = _fresh(tmp_path, "c")
    _import(older, text.replace("  min_lists: 5\n", ""), now, restore=False)
    assert _min_lists(older, "strict") is None


def test_restore_replaces_an_output_that_differs_only_in_min_lists(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    ensure_default_outputs(conn)
    update_output(conn, replace(get_output(conn, "ip-high"), min_lists=5))
    text = dump_config(conn, now=now)

    plain = _import(_fresh_defaults(tmp_path, "b"), text, now, restore=False)
    assert any("skipped Output ip-high" in line for line in plain.skipped)
    target = _fresh_defaults(tmp_path, "c")
    result = _import(target, text, now, restore=True)
    assert "restored Output ip-high from the file" in result.applied
    assert _min_lists(target, "ip-high") == 5


def test_restore_creates_missing_output_with_the_file_hash_and_reports_no_new_token(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    raw = create_output(conn, OutputSpec("partner", "ip", frozenset({"c2"}), "high", None, "plain"))
    assert raw is not None
    text = dump_config(conn, now=now)
    target = connect(tmp_path / "b.db")

    result = _import(target, text, now, restore=True)

    assert verify_token(target, "partner", raw)
    assert result.new_feed_tokens == {}
    assert "created Output partner" in result.applied
    assert "restored Feed Token for Output partner" in result.restored


def test_restore_api_tokens_skips_missing_user_and_existing_name(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    create_user(conn, "admin", "correct horse battery staple", now=now)
    create_user(conn, "bob", "correct horse battery staple", now=now)
    ok = create_api_token(conn, "ok-token", "admin", now=now)
    create_api_token(conn, "bobs", "bob", now=now)
    create_api_token(conn, "dupe", "admin", now=now)
    text = dump_config(conn, now=now)
    target = connect(tmp_path / "b.db")
    create_user(target, "admin", "correct horse battery staple", now=now)
    mine = create_api_token(target, "dupe", "admin", now=now)

    result = _import(target, text, now, restore=True)

    assert verify_api_token(target, ok, now=now) == "admin"
    assert verify_api_token(target, mine, now=now) == "admin"  # never replaced
    assert sorted(export_api_tokens_names(target)) == ["dupe", "ok-token"]
    assert "skipped API token bobs: user bob doesn't exist" in result.skipped
    assert "skipped API token dupe: a token with this name already exists" in result.skipped
    assert "restored API token ok-token for user admin" in result.restored
    without = _import(connect(tmp_path / "c.db"), text, now, restore=False)
    assert not any("API token" in line for line in without.skipped + without.restored)


def test_malformed_hash_is_skipped_with_a_reason(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    ensure_default_outputs(conn)
    create_user(conn, "admin", "correct horse battery staple", now=now)
    create_api_token(conn, "script", "admin", now=now)
    doc = export_config(conn, now=now)
    doc["outputs"][0]["feed_token_hash"] = "NOT-A-HASH"  # noqa: S105
    doc["outputs"][1]["feed_token_hash"] = hashlib.sha256(b"x").hexdigest().upper()
    doc["api_tokens"][0]["token_hash"] = "abc"  # noqa: S105
    doc["api_tokens"].append(
        {"name": "late", "user": "admin", "token_hash": "0" * 64, "created_at": "yesterday"}
    )
    doc["api_tokens"].append(
        {
            "name": "naive",
            "user": "admin",
            "token_hash": "1" * 64,
            "created_at": "2026-09-24T12:00:00",
        }
    )
    target = _fresh_defaults(tmp_path, "b")
    create_user(target, "admin", "correct horse battery staple", now=now)
    before = feed_token_hashes(target)
    names = [doc["outputs"][0]["name"], doc["outputs"][1]["name"]]

    result = apply_config(
        target,
        parse_config(yaml.safe_dump(doc).encode()),
        now=now,
        restore_tokens=True,
        restore_api_tokens=True,
    )

    after = feed_token_hashes(target)
    assert {n: after[n] for n in names} == {n: before[n] for n in names}
    assert any(f"skipped Feed Token for Output {names[0]}: " in line for line in result.skipped)
    assert any(f"skipped Feed Token for Output {names[1]}: " in line for line in result.skipped)
    assert any(line.startswith("skipped API token script: ") for line in result.skipped)
    assert any(line.startswith("skipped API token late: ") for line in result.skipped)
    assert any(line.startswith("skipped API token naive: ") for line in result.skipped)
    assert export_api_tokens_names(target) == []
    assert any(
        line.startswith("restored Feed Token for Output") for line in result.restored
    )  # rest imports


def test_older_files_import_with_the_flag(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    old = (
        b"threatcull_config: 1\n"
        b"outputs:\n"
        b"  - {name: ip-high, kind: ip, categories: [c2, malicious, scanner],\n"
        b"     min_tier: high, max_entries: null, format: plain}\n"
    )
    target = _fresh_defaults(tmp_path, "b")
    before = feed_token_hashes(target)
    result = apply_config(target, parse_config(old), now=now, restore_tokens=True)
    assert feed_token_hashes(target) == before
    assert result.restored == []


def test_restore_definition_change_resets_baseline_and_removes_the_stale_feed(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    ensure_default_outputs(conn)
    update_output(conn, OutputSpec("ip-high", "ip", frozenset({"c2"}), "low", 10, "csv"))
    text = dump_config(conn, now=now)
    target = _fresh_defaults(tmp_path, "b")
    record_published(target, "ip-high", 500, now=now, sources=["a"], groups={"a": "a"})
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    old_file = outputs_dir / "ip-high.txt"  # published under the old (plain) definition
    old_file.write_text("45.9.20.1\n")
    try:
        result = apply_config(
            target,
            parse_config(text.encode()),
            now=now,
            restore_tokens=True,
            outputs_dir=outputs_dir,
        )
        out = {o.name: o for o in list_outputs(target)}["ip-high"]
        assert (out.last_count, out.last_published_at, out.last_sources) == (None, None, None)
        assert not old_file.exists()
        assert "restored Output ip-high from the file" in result.applied
    finally:
        target.close()


def test_restore_reads_feed_token_hashes_once(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ensure_default_outputs(conn)
    for name in ("ip-high", "ip-medium"):
        rotate_token(conn, name)
    text = dump_config(conn, now=now)
    target = _fresh_defaults(tmp_path, "b")
    calls = {"n": 0}
    real = feed_token_hashes

    def counting(c: sqlite3.Connection) -> dict[str, str]:
        calls["n"] += 1
        return real(c)

    monkeypatch.setattr("threatcull.store.config.feed_token_hashes", counting)
    try:
        result = _import(target, text, now, restore=True)
        assert calls["n"] == 1
        assert "restored Feed Token for Output ip-high" in result.restored
        assert "restored Feed Token for Output ip-medium" in result.restored
    finally:
        target.close()


def test_restore_without_api_token_restore_skips_api_tokens(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    create_user(conn, "admin", "correct horse battery", now=now)
    raw = create_api_token(conn, "script", "admin", now=now)
    text = dump_config(conn, now=now)
    target = _fresh_defaults(tmp_path, "b")
    try:
        create_user(target, "admin", "another long password", now=now)
        result = apply_config(target, parse_config(text.encode()), now=now, restore_tokens=True)
        assert verify_api_token(target, raw, now=now) is None
        assert any(line.startswith("skipped API tokens") for line in result.skipped)
    finally:
        target.close()


def test_import_flags_an_existing_entry_as_my_network(conn: sqlite3.Connection) -> None:
    now = utcnow()
    add_entry(conn, "8.8.4.4", "home", now=now)
    doc = parse_config(
        b"threatcull_config: 1\nallowlist:\n  - {value: 8.8.4.4, note: other, mine: true}\n"
    )
    result = apply_config(conn, doc, now=now)
    entry = next(e for e in operator_entries(conn) if e.value == "8.8.4.4")
    assert entry.mine is True
    assert entry.note == "home"
    assert "flagged 8.8.4.4 as My network" in result.applied


def test_import_files_an_allowlist_source_as_infrastructure(
    conn: sqlite3.Connection, now: datetime
) -> None:
    apply_config(
        conn,
        parse_config(
            b"threatcull_config: 1\n"
            b"custom_sources:\n"
            b"  - {id: custom-wl, name: WL, url: 'https://feeds.example/wl.txt', role: allowlist,\n"
            b"     format: plain, kind: ip, category: malicious, enabled: true}\n"
        ),
        now=now,
    )
    (wl,) = export_config(conn, now=now)["custom_sources"]
    assert wl["category"] == "infrastructure"


@pytest.mark.parametrize("name", ["", "   "])
def test_a_custom_source_needs_a_name(conn: sqlite3.Connection, name: str) -> None:
    with pytest.raises(ValueError, match="needs a name"):
        add_custom_source(
            conn,
            source_id="custom-x",
            name=name,
            url="https://feeds.example/x.txt",
            fmt="plain",
            kind="ip",
            category="malicious",
        )


def _pair_sources(conn: sqlite3.Connection, *ids: str) -> None:
    sync_catalog(conn, [make_entry(id=sid, default_enabled=True) for sid in ids])


def _custom_list(conn: sqlite3.Connection) -> None:
    add_custom_source(
        conn,
        source_id="custom-mine",
        name="Mine",
        url="https://lists.example/mine.txt",
        fmt="plain",
        kind="ip",
        category="malicious",
    )


def test_list_pair_answers_survive_a_round_trip(
    conn: sqlite3.Connection, now: datetime, tmp_path: Path
) -> None:
    _pair_sources(conn, "a", "b", "c")
    _custom_list(conn)
    answer_pair(conn, "b", "custom-mine", "one")
    answer_pair(conn, "a", "b", "separate")
    conn.execute("INSERT INTO source_pairs VALUES ('a', 'c', NULL, 0.95)")  # an open question
    exported = export_config(conn, now=now)
    assert exported["source_pairs"] == [
        {"a": "a", "b": "b", "answer": "separate"},
        {"a": "b", "b": "custom-mine", "answer": "one"},
    ]

    other = connect(tmp_path / "other.sqlite3")
    _pair_sources(other, "a", "b", "c")  # the import adds the custom Source first
    answer_pair(other, "a", "b", "one")  # the file's answer replaces this one
    doc = parse_config(dump_config(conn, now=now).encode())
    result = apply_config(other, doc, now=now)
    assert list_pairs(other) == [
        PairQuestion("a", "b", "separate", None),
        PairQuestion("b", "custom-mine", "one", None),
    ]
    assert "kept lists a and b separate" in result.applied
    assert "counted lists b and custom-mine as one" in result.applied

    again = apply_config(other, doc, now=now)
    assert not [line for line in again.applied if "lists" in line]


def test_an_unusable_list_pair_is_skipped_and_the_rest_imports(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _pair_sources(conn, "a", "b")
    doc = parse_config(
        b"""
threatcull_config: 1
source_pairs:
  - {a: a, b: gone, answer: one}
  - {a: a, b: a, answer: one}
  - {a: b, b: a, answer: separate}
  - {a: a, b: b, answer: one}
"""
    )
    result = apply_config(conn, doc, now=now)
    assert result.skipped == [
        "skipped list pair a and gone: no Source with id 'gone'",
        "skipped list pair a and a: a pair needs two different Sources",
        "skipped list pair a and b: listed twice in the file",
    ]
    assert list_pairs(conn) == [PairQuestion("a", "b", "separate", None)]


def test_an_answer_about_a_skipped_custom_source_is_skipped_too(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _pair_sources(conn, "a", "b")
    doc = parse_config(
        b"""
threatcull_config: 1
custom_sources:
  - {id: a, name: Mine, url: "https://x.example/l", format: plain, kind: ip, category: malicious}
source_pairs:
  - {a: a, b: b, answer: one}
"""
    )
    result = apply_config(conn, doc, now=now)
    assert result.skipped == [
        "skipped custom Source a: id belongs to a Catalog Source",
        "skipped list pair a and b: custom Source a was skipped",
    ]
    assert list_pairs(conn) == []


def test_a_file_without_list_pairs_keeps_the_answers(
    conn: sqlite3.Connection, now: datetime
) -> None:
    _pair_sources(conn, "a", "b")
    answer_pair(conn, "a", "b", "one")
    apply_config(conn, parse_config(b"threatcull_config: 1\n"), now=now)
    assert list_pairs(conn) == [PairQuestion("a", "b", "one", None)]
