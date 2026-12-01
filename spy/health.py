"""Heartbeat file so `spy status` can tell whether the watcher is alive and
whether its last alert email actually went out."""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from spy.config import app_data_dir

log = logging.getLogger("spy.health")

HEARTBEAT_SECONDS = 5.0
# Generous: a busy or suspended laptop must not read as a stopped watcher.
STALE_AFTER_SECONDS = 60.0


@dataclass
class Health:
    pid: int = 0
    heartbeat_ts: float = 0.0  # 0.0 means "stopped"
    last_send_ok: bool | None = None  # None means "no alert this run"
    # What the watcher is acting on. None: written by an older version.
    armed: bool | None = None
    state_problem: str | None = None  # why it cannot read the state file

    def is_alive(self, now: float) -> bool:
        return self.heartbeat_ts > 0.0 and (now - self.heartbeat_ts) < STALE_AFTER_SECONDS


class HealthReporter:
    """Writes the watcher's Health. Write failures are logged, never raised.

    The watcher and sender threads share one reporter and its temporary file."""

    def __init__(self, path: Path):
        self.path = path
        self.health = Health(pid=os.getpid())
        self._write_failed = False
        self._lock = threading.Lock()

    def beat(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        with self._lock:
            if now - self.health.heartbeat_ts >= HEARTBEAT_SECONDS:
                self.health.heartbeat_ts = now
                self._write()

    def record_state(self, armed: bool, problem: str | None) -> None:
        with self._lock:
            if (armed, problem) != (self.health.armed, self.health.state_problem):
                self.health.armed = armed
                self.health.state_problem = problem
                self._write()

    def record_send(self, ok: bool) -> None:
        with self._lock:
            self.health.last_send_ok = ok
            self._write()

    def stop(self) -> None:
        with self._lock:
            self.health.heartbeat_ts = 0.0
            self._write()

    def _write(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(asdict(self.health)), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as e:
            if not self._write_failed:  # once, not on every heartbeat
                log.warning("Cannot write health file: %s", e)
            self._write_failed = True
        else:
            self._write_failed = False


def read_health(path: Path) -> Health | None:
    try:
        return Health(**json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return None


def default_health_path() -> Path:
    return app_data_dir() / "health.json"
