# SPDX-License-Identifier: AGPL-3.0-only
import errno
import os
from pathlib import Path

import pytest

from threatcull.outputs import files
from threatcull.outputs.files import holds, sync_directory
from threatcull.outputs.formats import FORMATS, OutputFormat
from threatcull.outputs.render import RenderContext, entry, head, tail
from threatcull.policy.scoring import ScoredIndicator
from threatcull.store.outputs import OutputSpec


def _failing_fsync(code: int) -> object:
    def fsync(fd: int) -> None:
        raise OSError(code, os.strerror(code))

    return fsync


@pytest.mark.parametrize("code", [errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP])
def test_a_filesystem_that_cannot_sync_directories_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    monkeypatch.setattr(os, "fsync", _failing_fsync(code))
    sync_directory(tmp_path)


def test_a_real_fsync_failure_propagates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", _failing_fsync(errno.EIO))
    with pytest.raises(OSError, match=os.strerror(errno.EIO)) as raised:
        sync_directory(tmp_path)
    assert raised.value.errno == errno.EIO


def test_a_directory_that_cannot_be_opened_propagates(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        sync_directory(tmp_path / "missing")


def _publish(path: Path, fmt: OutputFormat, values: list[str]) -> OutputSpec:
    ctx = RenderContext("out", "2026-01-01T00:00:00+00:00", (), {"s": "listed.example.com"})
    seen = "2026-01-01T00:00:00+00:00"
    items = [
        ScoredIndicator(v, "domain", 1, "low", ("s",), frozenset({"malicious"}), seen, seen)
        for v in values
    ]
    body = "".join(entry(fmt, item, ctx, i) for i, item in enumerate(items))
    path.write_text(head(fmt, ctx, len(items)) + body + tail(fmt, len(items)))
    return OutputSpec("out", "domain", frozenset({"malicious"}), "low", None, fmt)


@pytest.mark.parametrize("fmt", list(FORMATS))
@pytest.mark.parametrize("chunk", [7, 1024 * 1024])
def test_holds_finds_whole_entries_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: OutputFormat, chunk: int
) -> None:
    monkeypatch.setattr(files, "_CHUNK_SIZE", chunk)
    path = tmp_path / "out"
    listed = ["first.example.org", "sub.evil.example.org", "last.example.org"]
    spec = _publish(path, fmt, listed)
    assert all(holds(path, spec, value) for value in listed)
    # Part of an entry, a longer name, and a name that only the Source column holds.
    for value in ("evil.example.org", "last.example.org.au", "irst.example.org"):
        assert not holds(path, spec, value)
    assert not holds(path, spec, "listed.example.com")


def test_an_output_without_a_file_holds_nothing(tmp_path: Path) -> None:
    spec = OutputSpec("out", "ip", frozenset({"malicious"}), "low", None, "plain")
    assert not holds(tmp_path / "missing.txt", spec, "45.9.20.1")
