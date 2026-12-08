# SPDX-License-Identifier: AGPL-3.0-only
"""PipelineRunner: Fetch + Compile, one run at a time, off the request thread.

The pipeline itself is ``threatcull.pipeline.run_pipeline``, which the CLI runs
too. This module adds what the web app and the scheduler need around it: the
lock, the background thread and the status the UI reads.

Every run opens its own database connection (never a request's: a
``sqlite3.Connection`` must not be shared across threads) and closes it when
done. A non-blocking ``threading.Lock`` makes runs single-flight: a second
"Run now", or a Run now during a scheduled run, returns ``already_running``
straight away instead of queueing or crashing. The scheduler's per-Source
Fetches (:meth:`PipelineRunner.run_source`) take the same lock.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import Thread
from typing import Literal

from threatcull.clock import ts, utcnow
from threatcull.datadir import outputs_dir
from threatcull.fetcher import Fetcher, spooling_fetcher
from threatcull.fetching import FetchOutcome, fetch_source, record_crashed_fetch
from threatcull.health import stale_source_ids
from threatcull.pipeline import failed_sources, run_pipeline
from threatcull.store.db import open_database
from threatcull.store.errors import NotFoundError
from threatcull.store.runs import latest_run_id
from threatcull.store.settings import load_settings
from threatcull.store.sources import get_source

log = logging.getLogger(__name__)

RunStatus = Literal["ok", "not_modified", "blocked", "failed", "already_running", "skipped"]


@dataclass(frozen=True, slots=True)
class RunResult:
    """What one PipelineRunner run did, for the UI (the Runs table has the history)."""

    status: RunStatus
    fetched: int = 0
    failed_sources: tuple[str, ...] = ()
    counts: dict[str, int] = field(default_factory=dict)
    reasons: tuple[str, ...] = ()
    error: str | None = None
    finished_at: str | None = None
    # False when a Fetch changed nothing a Compile would pick up: the list is the same
    # and the Source was not Stale before. The scheduler then skips its Compile.
    needs_compile: bool = True
    # What started the run (the Runs page names it); None for a single scheduled Fetch.
    trigger: Trigger | None = None


# What started the run in progress, for the status line.
Trigger = Literal["run_now", "force_compile", "scheduled_fetch", "scheduled_compile"]

# How the status line names each Trigger: "started by Run now".
TRIGGER_LABELS: Mapping[Trigger, str] = {
    "run_now": "Run now",
    "force_compile": "Force Compile",
    "scheduled_fetch": "the schedule",
    "scheduled_compile": "the schedule",
}


@dataclass(frozen=True, slots=True)
class ActiveRun:
    """The run holding the lock right now."""

    trigger: Trigger
    started_at: str
    fetch: bool  # True: fetches Sources (all of them, or ``source_id`` only)
    source_id: str | None = None
    # The highest Run id when this run began: its own Run rows come after it, so
    # a row left "running" by an earlier, interrupted run is never mistaken for it.
    after_run_id: int = 0


ALREADY_RUNNING = RunResult("already_running")
SKIPPED = RunResult("skipped")


class PipelineRunner:
    """Runs Fetches and Compiles for the web app and the scheduler, never two at once."""

    def __init__(
        self, data_dir: Path, *, fetcher_factory: Callable[[], Fetcher] = spooling_fetcher
    ) -> None:
        self._data_dir = data_dir
        self._fetcher_factory = fetcher_factory
        self._lock = threading.Lock()
        # Notified whenever the lock is released, so wait() wakes up however
        # the run was started (background thread, or a synchronous caller).
        self._idle = threading.Condition()
        self.last_result: RunResult | None = None
        # Set while a run holds the lock; read by the status line on other threads.
        self.active: ActiveRun | None = None

    def is_running(self) -> bool:
        return self._lock.locked()

    def run(self, *, force: bool = False) -> RunResult:
        """Fetch every enabled Source, then Compile; ``already_running`` if busy."""
        with self._held("run_now", fetch=True) as held:
            return self._run_locked(fetch=True, force=force) if held else ALREADY_RUNNING

    def compile_only(self, *, force: bool = False) -> RunResult:
        """Compile without fetching (``force`` overrides a blocked Shrink Guard)."""
        trigger: Trigger = "force_compile" if force else "scheduled_compile"
        with self._held(trigger, fetch=False) as held:
            return self._run_locked(fetch=False, force=force) if held else ALREADY_RUNNING

    def run_source(self, source_id: str) -> RunResult:
        """Fetch one Source (the scheduler's per-Source job); no Compile.

        ``already_running`` straight away if another run holds the lock (the
        scheduler skips that tick), ``skipped`` if the Source is gone or
        disabled by now. Never raises: a crash is logged and recorded as a
        failed Fetch Run. Does not touch :attr:`last_result`, which is the
        last whole pipeline run.
        """
        with self._held("scheduled_fetch", fetch=True, source_id=source_id) as held:
            return self._fetch_one_locked(source_id) if held else ALREADY_RUNNING

    def start_background(self, force: bool = False, *, fetch: bool = True) -> bool:
        """Start :meth:`run` in a daemon thread; ``False`` if a run is in progress.

        ``fetch=False`` starts :meth:`compile_only` instead (Force Compile), so a
        long Compile never holds a web request open. The lock is taken here,
        before the thread starts, so a second call straight after this one
        already sees the run as in progress.
        """
        if not self._claim("run_now" if fetch else "force_compile", fetch=fetch):
            return False
        try:
            thread = Thread(
                target=self._background, args=(force, fetch), name="threatcull-run", daemon=True
            )
            thread.start()
        except BaseException:
            self._release()
            raise
        return True

    def wait(self, timeout: float) -> bool:
        """Wait up to ``timeout`` seconds until no run holds the lock; ``True`` once idle.

        Covers every kind of run: a background one, a synchronous
        ``run``/``compile_only``/``run_source`` on another thread, or none.
        """
        with self._idle:
            return self._idle.wait_for(lambda: not self._lock.locked(), timeout)

    def _claim(self, trigger: Trigger, *, fetch: bool, source_id: str | None = None) -> bool:
        """Take the lock without waiting and record the run; ``False`` if a run holds it.

        A caller that gets ``True`` owns the lock and must call :meth:`_release`.
        """
        if not self._lock.acquire(blocking=False):
            return False
        self._begin(trigger, fetch=fetch, source_id=source_id)
        return True

    @contextmanager
    def _held(
        self, trigger: Trigger, *, fetch: bool, source_id: str | None = None
    ) -> Iterator[bool]:
        """:meth:`_claim` for the block: yields whether this run got the lock.

        The lock is released when the block ends, also when it raises.
        """
        if not self._claim(trigger, fetch=fetch, source_id=source_id):
            yield False
            return
        try:
            yield True
        finally:
            self._release()

    def _begin(self, trigger: Trigger, *, fetch: bool, source_id: str | None = None) -> None:
        """Record the run that just took the lock (best effort: only the status line reads it)."""
        mark = 0
        try:
            conn = open_database(self._data_dir)
            try:
                mark = latest_run_id(conn) or 0
            finally:
                conn.close()
        except Exception:
            log.warning("could not read the latest Run id for the status line", exc_info=True)
        self.active = ActiveRun(trigger, ts(utcnow()), fetch, source_id, mark)

    def _release(self) -> None:
        with self._idle:
            self.active = None
            self._lock.release()
            self._idle.notify_all()

    def _background(self, force: bool, fetch: bool) -> None:
        try:
            self._run_locked(fetch=fetch, force=force)
        finally:
            self._release()

    def _fetch_one_locked(self, source_id: str) -> RunResult:
        """One Source's Fetch; the caller holds the lock. Never raises."""
        mark: int | None = None  # Runs above this id were started by this call
        try:
            conn = open_database(self._data_dir)
            try:
                mark = latest_run_id(conn)
                try:
                    source = get_source(conn, source_id)
                except NotFoundError:
                    return SKIPPED
                if not source.enabled:
                    return SKIPPED
                now = utcnow()
                # A Stale Source's Sightings don't count; a Fetch that succeeds brings
                # them back even when the list itself is unchanged.
                was_stale = bool(stale_source_ids([source], now=now, settings=load_settings(conn)))
                outcome = fetch_source(conn, source, self._fetcher_factory(), now=now)
            finally:
                conn.close()
        except Exception as exc:
            log.exception("scheduled Fetch of %s failed", source_id)
            error = f"{type(exc).__name__}: {exc}"
            self._record_failed_fetch(source_id, error, mark)
            return RunResult(
                "failed", failed_sources=(source_id,), error=error, finished_at=ts(utcnow())
            )
        if outcome.status == "failed":
            return RunResult(
                "failed",
                fetched=1,
                failed_sources=(source_id,),
                error=outcome.error,
                finished_at=ts(utcnow()),
            )
        return RunResult(
            outcome.status,
            fetched=1,
            finished_at=ts(utcnow()),
            needs_compile=outcome.status == "ok" or was_stale,
        )

    def _record_failed_fetch(self, source_id: str, error: str, mark: int | None) -> None:
        """Best effort: a crash outside ``fetch_source`` still shows up in the Runs."""
        try:
            conn = open_database(self._data_dir)
            try:
                record_crashed_fetch(conn, source_id, error, now=utcnow(), after_run_id=mark)
            finally:
                conn.close()
        except Exception:
            log.exception("could not record the failed Fetch of %s", source_id)

    def _run_locked(self, *, fetch: bool, force: bool) -> RunResult:
        """The run itself; the caller holds the lock. Never raises."""
        fetched = 0
        failed: tuple[str, ...] = ()
        trigger = self.active.trigger if self.active is not None else None

        def note_fetches(outcomes: tuple[FetchOutcome, ...]) -> None:
            # Kept for the result even when the Compile that follows raises.
            nonlocal fetched, failed
            fetched, failed = len(outcomes), failed_sources(outcomes)

        try:
            conn = open_database(self._data_dir)
            try:
                report = run_pipeline(
                    conn,
                    outputs_dir(self._data_dir),
                    self._fetcher_factory() if fetch else None,
                    force=force,
                    on_fetched=note_fetches,
                ).compile
            finally:
                conn.close()
        except Exception as exc:
            # compile_outputs has already recorded a failed Run where it got that far.
            log.exception("pipeline run failed")
            result = RunResult(
                "failed",
                fetched=fetched,
                failed_sources=failed,
                error=f"{type(exc).__name__}: {exc}",
                finished_at=ts(utcnow()),
                trigger=trigger,
            )
        else:
            result = RunResult(
                report.status,
                fetched=fetched,
                failed_sources=failed,
                counts=dict(report.counts),
                reasons=report.reasons,
                finished_at=ts(utcnow()),
                trigger=trigger,
            )
        self.last_result = result
        return result
