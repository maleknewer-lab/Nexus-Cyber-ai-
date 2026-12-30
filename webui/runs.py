"""
Background scan runs for the web UI.

A run goes through exactly the CLI's pipeline (``nexus_cli.build_modules`` and
``build_analysis``), so options, defaults and scope gates cannot drift apart.
This file only adds a worker thread and bookkeeping for progress.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import List, Optional, Sequence

from core.history import ScanHistory, ScanRecord, utc_now
from core.orchestrator import Orchestrator
from core.scope import Scope, ScopeError
import poc as poc_gen
from nexus_cli import build_analysis, build_modules, build_parser

MODULES = ("recon", "sast", "authz", "finance", "sca", "dast")
_MAX_LOG_LINES = 5000

log = logging.getLogger("nexus.web")


class RunBusyError(Exception):
    """A scan is already in progress."""


class Run:
    def __init__(self, scope_path: str, record: ScanRecord) -> None:
        self.scope_path = scope_path
        self.record = record  # complete once ``state`` is no longer "running"
        self.state = "running"  # running | done | aborted | failed
        self.steps = [
            {"target": t, "module": m, "state": "pending", "count": 0}
            for t in record.targets for m in record.modules
        ]
        self.log: List[str] = []

    def on_progress(self, target: str, module: str, state: str, count: int) -> None:
        for step in self.steps:
            if step["target"] == target and step["module"] == module:
                step.update(state=state, count=count)

    def snapshot(self, since: int = 0) -> dict:
        lines, rec = self.log[since:], self.record
        return {
            "id": rec.id, "scope": self.scope_path, "targets": rec.targets,
            "modules": rec.modules, "active": rec.active, "state": self.state,
            "error": rec.error, "started_at": rec.started_at,
            "finished_at": rec.finished_at, "steps": self.steps,
            "log": lines, "log_next": since + len(lines),
        }


class _RunLogHandler(logging.Handler):
    """Copies the framework's own log lines into the run."""

    def __init__(self, run: Run) -> None:
        super().__init__(logging.INFO)
        self.run = run

    def emit(self, record: logging.LogRecord) -> None:
        if len(self.run.log) >= _MAX_LOG_LINES:
            return
        clock = datetime.fromtimestamp(record.created).strftime("%H:%M:%S")
        self.run.log.append(f"{clock} {record.levelname} {record.name}: {record.getMessage()}")


class RunManager:
    """Holds the current (or last) run. Only one scan runs at a time."""

    def __init__(self) -> None:
        self.history = ScanHistory()
        self._lock = threading.Lock()
        self.current: Optional[Run] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, scope: Scope, scope_path: str, targets: Sequence[str],
              modules: Sequence[str], active: bool) -> Run:
        """Validate against ``scope`` and start scanning in the background."""
        targets = list(dict.fromkeys(targets))
        modules = [m for m in MODULES if m in set(modules)]
        if not targets:
            raise ValueError("Select at least one target.")
        if not modules:
            raise ValueError("Select at least one module.")
        for name in targets:
            scope.authorize(name)  # fail closed before anything starts

        argv = [f"--scope={scope_path}"]
        argv += [f"--skip-module={m}" for m in MODULES if m not in modules]
        if active:
            argv.append("--dast-active")
        args = build_parser().parse_args(argv)

        with self._lock:
            if self.current is not None and self.current.state == "running":
                raise RunBusyError("A scan is already running.")
            run = self.current = Run(scope_path, ScanRecord(
                engagement=scope.engagement, targets=targets, modules=modules,
                state="running", active=active, scope_path=scope_path))
        orchestrator = Orchestrator(
            scope, build_modules(args), analysis=build_analysis(args),
            on_progress=run.on_progress,
        )
        self._thread = threading.Thread(
            target=self._work, args=(run, orchestrator), name="nexus-scan", daemon=True)
        self._thread.start()
        return run

    def wait(self, timeout: Optional[float] = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def load(self, scan_id: str) -> ScanRecord:
        """A finished scan, also when it could not be written to disk."""
        run = self.current
        if run is not None and run.record.id == scan_id:
            if run.state == "running":
                raise KeyError(scan_id)
            return run.record
        return self.history.load(scan_id)

    def _work(self, run: Run, orchestrator: Orchestrator) -> None:
        record = run.record
        logger = logging.getLogger("nexus")
        handler, old_level = _RunLogHandler(run), logger.level
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        state = "failed"
        try:
            # Target by target, so an abort keeps what earlier targets found.
            for name in record.targets:
                record.results[name] = orchestrator.run_target(name)
            state = "done"
        except ScopeError as exc:
            state = "aborted"
            record.error = str(exc)
            log.error("Scope violation (aborted): %s", exc)
        except Exception as exc:  # noqa: BLE001 - must reach the UI, not vanish in a thread
            record.error = str(exc) or type(exc).__name__
            log.exception("Scan failed: %s", exc)
        finally:
            # Generate PoCs for whatever was found (pure/offline; never executed
            # from the web UI — running a PoC is a CLI, local-only action).
            try:
                poc_gen.annotate_results(record.results)
            except Exception as exc:  # noqa: BLE001 - PoCs are a nice-to-have, not the scan
                log.error("Could not generate PoCs: %s", exc)
            record.finished_at = utc_now()
            record.state = state
            record.coverage, record.failed_steps = orchestrator.coverage, orchestrator.failed
            record.tool_runs = orchestrator.tool_runs
            try:
                self.history.save(record)
            except Exception as exc:  # noqa: BLE001 - the results are still shown
                log.error("Could not record the scan in the history: %s", exc)
            logger.removeHandler(handler)
            logger.setLevel(old_level)
            run.state = state  # last: the UI fetches results once this changes
