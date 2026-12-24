# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path

import pytest

from tests.factories import dump_yaml
from threatcull.catalog import shipped_catalog
from threatcull.cli import main
from threatcull.datadir import data_dir_lock
from threatcull.store.db import connect, open_database
from threatcull.store.outputs import verify_token
from threatcull.store.source_pairs import answer_pair


def _catalog(tmp_path: Path) -> Path:
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    (feeds / "a.txt").write_text("45.9.20.1\n45.9.20.2\n", encoding="utf-8")
    (feeds / "b.txt").write_text("45.9.20.1\n", encoding="utf-8")
    (feeds / "c.txt").write_text("45.9.20.1\n", encoding="utf-8")
    (feeds / "nc.txt").write_text("45.9.20.9\n", encoding="utf-8")
    common = {
        "format": "plain",
        "kind": "ip",
        "category": "malicious",
        "refresh_minutes": 60,
    }
    sources = [
        {
            **common,
            "id": f"src-{n}",
            "name": f"Source {n.upper()}",
            "url": (feeds / f"{n}.txt").as_uri(),
            "default_enabled": True,
        }
        for n in ("a", "b", "c")
    ]
    sources.append(
        {
            **common,
            "id": "src-nc",
            "name": "NC",
            "url": (feeds / "nc.txt").as_uri(),
        }
    )
    path = tmp_path / "catalog.yaml"
    path.write_text(dump_yaml({"sources": sources}), encoding="utf-8")
    return path


@pytest.fixture
def cli(tmp_path: Path) -> list[str]:
    return ["--data-dir", str(tmp_path / "data"), "--catalog", str(_catalog(tmp_path))]


def test_init_prints_feed_tokens_once(cli: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*cli, "init"]) == 0
    assert capsys.readouterr().out.count("Feed Token for Output") == 5
    assert main([*cli, "init"]) == 0
    assert "Feed Token" not in capsys.readouterr().out


def test_run_publishes_outputs_and_lookup_explains(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "run"]) == 0
    high = (tmp_path / "data" / "outputs" / "ip-high.txt").read_text()
    assert [line for line in high.splitlines() if not line.startswith("#")] == ["45.9.20.1"]
    capsys.readouterr()
    assert main([*cli, "lookup", "45.9.20.1"]) == 0
    out = capsys.readouterr().out
    assert "score 3 (high)" in out
    assert "Source A" in out
    assert "ip-high" in out
    assert "ip-medium (cap 25000)" in out


def test_lookup_explains_lists_counted_as_one(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "run"]) == 0
    conn = open_database(tmp_path / "data")
    try:
        answer_pair(conn, "src-a", "src-b", "one")
    finally:
        conn.close()
    capsys.readouterr()
    assert main([*cli, "lookup", "45.9.20.1"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert "  In 3 lists, counted as 2: Source A and Source B count as one" in lines
    assert main([*cli, "lookup", "45.9.20.9"]) == 0
    assert "counted as" not in capsys.readouterr().out


def test_a_noncommercial_source_can_be_enabled(
    cli: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "sources", "enable", "src-nc"]) == 0


def test_allowlist_commands(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "allow", "add", "45.9.20.1", "--note", "partner"]) == 0
    assert main([*cli, "allow", "list"]) == 0
    assert "45.9.20.1  partner" in capsys.readouterr().out
    assert main([*cli, "run"]) == 0
    medium = (tmp_path / "data" / "outputs" / "ip-medium.txt").read_text()
    assert "45.9.20.1" not in medium.replace("# ", "")
    assert main([*cli, "allow", "remove", "45.9.20.1"]) == 0
    assert main([*cli, "allow", "remove", "45.9.20.1"]) == 1


def test_allow_add_refuses_a_value_already_on_the_allowlist(
    cli: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "allow", "add", "45.9.20.1", "--note", "partner"]) == 0
    assert main([*cli, "allow", "add", "45.9.20.1", "--note", "other"]) == 1
    assert "already on the allowlist" in capsys.readouterr().err
    assert main([*cli, "allow", "list"]) == 0
    assert "45.9.20.1  partner" in capsys.readouterr().out


def test_sources_list_and_disable(cli: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*cli, "sources", "disable", "src-a"]) == 0
    capsys.readouterr()
    assert main([*cli, "sources", "list"]) == 0
    out = capsys.readouterr().out
    assert "off  src-a" in out
    assert "on   src-b" in out


def test_custom_source(cli: list[str], tmp_path: Path) -> None:
    hp = tmp_path / "hp.txt"
    hp.write_text("45.9.21.1\n", encoding="utf-8")
    assert (
        main(
            [
                *cli,
                "sources",
                "add-custom",
                "--id",
                "custom-hp",
                "--name",
                "Honeypot",
                "--url",
                hp.as_uri(),
                "--format",
                "plain",
                "--kind",
                "ip",
                "--category",
                "scanner",
            ]
        )
        == 0
    )
    assert main([*cli, "sources", "enable", "custom-hp"]) == 0
    assert main([*cli, "fetch", "custom-hp"]) == 0


def test_fetch_reports_failures_on_stderr_and_exits_1(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "feeds" / "b.txt").unlink()
    assert main([*cli, "fetch"]) == 1
    captured = capsys.readouterr()
    assert "FAIL src-b: cannot read" in captured.err
    assert "FAIL" not in captured.out
    assert "ok   src-a" in captured.out
    assert "ok   src-c" in captured.out


def test_run_compiles_after_a_failed_fetch_then_exits_1(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "run"]) == 0
    (tmp_path / "feeds" / "b.txt").unlink()
    (tmp_path / "data" / "outputs" / "ip-high.txt").unlink()
    capsys.readouterr()
    assert main([*cli, "run"]) == 1
    captured = capsys.readouterr()
    assert "FAIL src-b" in captured.err
    assert "ip-high: 1" in captured.out
    assert (tmp_path / "data" / "outputs" / "ip-high.txt").exists()


def test_compile_blocked_exit_code(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "run"]) == 0
    (tmp_path / "feeds" / "a.txt").write_text("45.9.20.1\n", encoding="utf-8")
    (tmp_path / "feeds" / "b.txt").write_text("45.9.21.1\n", encoding="utf-8")
    (tmp_path / "feeds" / "c.txt").write_text("45.9.21.1\n", encoding="utf-8")
    assert main([*cli, "run"]) == 2
    assert "would shrink" in capsys.readouterr().out
    assert main([*cli, "compile", "--force"]) == 0


def test_outputs_list_and_rotate(cli: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*cli, "outputs", "list"]) == 0
    listed = capsys.readouterr().out
    assert "ip-high" in listed
    assert "lists=-" in listed
    assert main([*cli, "outputs", "rotate-token", "ip-high"]) == 0
    assert "Feed Token for Output 'ip-high'" in capsys.readouterr().out
    assert main([*cli, "outputs", "rotate-token", "nope"]) == 1


def test_lookup_rejects_private_values(cli: list[str]) -> None:
    assert main([*cli, "lookup", "10.0.0.1"]) == 1


def test_missing_catalog_file_reports_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["--data-dir", str(tmp_path / "data"), "--catalog", str(tmp_path / "missing.yaml")]
    assert main([*args, "init"]) == 1
    assert capsys.readouterr().err.startswith("error:")


def test_invalid_catalog_yaml_reports_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("sources: [unclosed", encoding="utf-8")
    args = ["--data-dir", str(tmp_path / "data"), "--catalog", str(bad)]
    assert main([*args, "init"]) == 1
    assert capsys.readouterr().err.startswith("error:")


def test_allow_import_file(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    listing = tmp_path / "allow.csv"
    listing.write_text("value,note\n8.8.8.8,dns\nbad value\n", encoding="utf-8")
    assert main([*cli, "init"]) == 0
    capsys.readouterr()
    assert main([*cli, "allow", "import", str(listing)]) == 0
    out = capsys.readouterr().out
    assert "imported 1 new entry, 0 already present" in out
    assert "line 3: 'bad value'" in out
    assert main([*cli, "allow", "import", str(tmp_path / "missing.txt")]) == 1


def test_compile_reports_outputs_whose_guard_baseline_was_reset(
    cli: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "init"]) == 0
    assert main([*cli, "run"]) == 0
    assert main([*cli, "sources", "disable", "src-a"]) == 0
    capsys.readouterr()
    assert main([*cli, "compile"]) == 0
    assert (
        "baseline reset (a Source was disabled, lists now count as one" in capsys.readouterr().out
    )


def test_custom_allowlist_source_without_an_id(
    cli: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["sources", "add-custom", "--name", "My WL", "--url", "https://example.com/wl.txt"]
    assert main([*cli, *args, "--kind", "domain", "--allowlist"]) == 0
    assert "added custom-my-wl" in capsys.readouterr().out
    assert main([*cli, "sources", "list"]) == 0
    listed = next(line for line in capsys.readouterr().out.splitlines() if "custom-my-wl" in line)
    assert "allowlist" in listed


def test_catalog_show_and_update_from_a_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = ["--data-dir", str(tmp_path / "data")]
    assert main([*data, "catalog", "show"]) == 0
    assert "shipped with ThreatCull" in capsys.readouterr().out
    shipped = shipped_catalog()
    sources = [e.model_dump(mode="json") for e in shipped.entries]
    extra = {**sources[0], "id": "fresh-list", "family": "fresh-list", "default_enabled": True}
    update = tmp_path / "catalog.yaml"
    update.write_text(dump_yaml({"revision": shipped.revision + 1, "sources": [*sources, extra]}))
    assert main([*data, "catalog", "update", "--file", str(update)]) == 0
    out = capsys.readouterr().out
    assert "1 new Source (disabled)" in out
    assert "  new: fresh-list" in out
    assert main([*data, "catalog", "show"]) == 0
    assert "saved by an update" in capsys.readouterr().out
    assert main([*data, "sources", "list"]) == 0
    listed = next(line for line in capsys.readouterr().out.splitlines() if "fresh-list" in line)
    assert listed.startswith("off")
    assert main([*data, "catalog", "update", "--url", "http://feeds.example/c.yaml"]) == 1
    assert "https" in capsys.readouterr().err


def test_sources_list_shows_changes_and_frozen(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main([*cli, "fetch"]) == 0
    conn = connect(tmp_path / "data" / "threatcull.db")
    try:
        conn.execute(
            "UPDATE sources SET last_changed_at = '2021-10-06T00:00:00+00:00' WHERE id = 'src-a'"
        )
    finally:
        conn.close()
    capsys.readouterr()
    assert main([*cli, "sources", "list"]) == 0
    lines = {line.split()[1]: line for line in capsys.readouterr().out.splitlines()}
    assert lines["src-a"].endswith("· changed 2021-10-06 FROZEN")
    assert "· changed " in lines["src-b"]
    assert not lines["src-b"].endswith("FROZEN")


def test_config_import_restore_tokens_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = ["--data-dir", str(tmp_path / "a")]
    target = ["--data-dir", str(tmp_path / "b")]
    backup = tmp_path / "backup.yaml"
    assert main([*source, "outputs", "rotate-token", "ip-high"]) == 0
    raw = capsys.readouterr().out.split()[-1]
    assert main([*source, "config", "export", "-o", str(backup)]) == 0
    assert main([*target, "outputs", "list"]) == 0
    capsys.readouterr()

    assert main([*target, "config", "import", str(backup)]) == 0
    plain = capsys.readouterr().out
    assert "restored" not in plain
    assert "Feeds stay empty" not in plain

    assert main([*target, "config", "import", "--restore-tokens", str(backup)]) == 0
    out = capsys.readouterr().out
    assert "restored Feed Token for Output ip-high" in out
    assert "Feeds stay empty until the next Compile: click Run now or wait for the schedule." in out
    conn = connect(tmp_path / "b" / "threatcull.db")
    try:
        assert verify_token(conn, "ip-high", raw)
    finally:
        conn.close()


def test_add_custom_with_a_taken_id_is_an_error_not_a_traceback(
    cli: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    args = [*cli, "sources", "add-custom", "--id", "custom-x", "--name", "X"]
    args += ["--url", "https://example.com/x.txt", "--kind", "ip"]
    assert main(args) == 0
    assert main(args) == 1
    assert "error: custom-x is already taken" in capsys.readouterr().err


def test_add_custom_refuses_a_negative_csv_column(
    cli: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    args = [*cli, "sources", "add-custom", "--id", "custom-x", "--name", "X", "--format", "csv"]
    args += ["--url", "https://example.com/x.csv", "--kind", "ip", "--csv-column", "-1"]
    assert main(args) == 1
    assert "error: the CSV column of a custom Source must be 0 or more" in capsys.readouterr().err
    assert main([*cli, "sources", "list"]) == 0
    assert "custom-x" not in capsys.readouterr().out


@pytest.mark.parametrize("command", [["fetch"], ["compile"], ["compile", "--force"], ["run"]])
def test_fetch_and_compile_refuse_to_run_next_to_serve(
    cli: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str], command: list[str]
) -> None:
    assert main([*cli, "init"]) == 0
    capsys.readouterr()
    with data_dir_lock(tmp_path / "data"):  # what a running `serve` holds
        assert main([*cli, *command]) == 1
    assert "error:" in capsys.readouterr().err
