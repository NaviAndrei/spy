"""Persisted armed/disarmed state, shared between the running service and
one-off CLI invocations (`spy arm`, `spy disarm`, `spy status`).

Stored as JSON so it's trivial to inspect/debug by hand. Writes are atomic
(write to a temp file + os.replace) so a concurrent reader never sees a
half-written file.
"""
from __future__ import annotations

import json
import logging
import os
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

log = logging.getLogger("spy.state")


@dataclass
class State:
    armed: bool = False
    last_alert_ts: float = 0.0  # epoch seconds; 0.0 means "never"

    def in_cooldown(self, now: float, cooldown_seconds: float) -> bool:
        """True if an alert fired recently enough that a new one should be suppressed."""
        if self.last_alert_ts <= 0.0:
            return False
        return (now - self.last_alert_ts) < cooldown_seconds


class StateStore:
    """Reads/writes a State to a JSON file at `path`."""

    def __init__(self, path: Path):
        self.path = path
        self._read_failed = False

    def load(self) -> State:
        if not self.path.is_file():
            return State()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            if not self._read_failed:  # once, not on every poll
                log.warning("Cannot read state file, treating as disarmed: %s", e)
            self._read_failed = True
            return State()
        self._read_failed = False
        return State(
            armed=bool(data.get("armed", False)),
            last_alert_ts=float(data.get("last_alert_ts", 0.0)),
        )

    def save(self, state: State) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".spy-state-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(state), f)
            os.replace(tmp_path, self.path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def arm(self) -> State:
        state = self.load()
        state.armed = True
        self.save(state)
        return state

    def disarm(self) -> State:
        state = self.load()
        state.armed = False
        self.save(state)
        return state

    def record_alert(self, when: float | None = None) -> State:
        state = self.load()
        state.last_alert_ts = when if when is not None else time.time()
        self.save(state)
        return state


def default_state_path() -> Path:
    from spy.config import app_data_dir

    return app_data_dir() / "state.json"
