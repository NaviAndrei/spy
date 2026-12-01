"""Persisted armed/disarmed state, shared between the running service and
one-off CLI invocations (`spy arm`, `spy disarm`, `spy status`).

Stored as JSON so it's trivial to inspect/debug by hand. Every read and write
holds `state.lock`, so no change is made from a stale read and no spy process
has the file open while another replaces it. Writes go to a temporary file that
is then moved into place.

A file that cannot be read never means "disarmed": the last state that was read
is kept, and `problem` says what is wrong.
"""
from __future__ import annotations

import json
import logging
import math
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from spy.instance import file_lock

log = logging.getLogger("spy.state")

LOCK_TIMEOUT_SECONDS = 5.0
# Another program, such as an antivirus scan, may hold the file for a moment.
RETRY_SECONDS = 1.0
# What reading a damaged, missing or locked file can raise.
UNREADABLE = (OSError, ValueError, TypeError, OverflowError, RecursionError)


@dataclass
class State:
    armed: bool = False
    last_alert_ts: float = 0.0  # epoch seconds; 0.0 means "never"
    disarms: int = 0  # goes up at each disarm, so a quick re-arm cannot hide one

    def alerted_at(self, now: float) -> float:
        """The last alert time, or 0.0 if it lies in the future: the clock was
        set back, and trusting it would silence every alert until then."""
        return self.last_alert_ts if self.last_alert_ts <= now else 0.0

    def in_cooldown(self, now: float, cooldown_seconds: float) -> bool:
        """True if an alert fired recently enough that a new one should be suppressed."""
        last = self.alerted_at(now)
        if last <= 0.0:
            return False
        return (now - last) < cooldown_seconds


def _parse(text: str) -> State:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise TypeError("not a JSON object")
    armed = data.get("armed")
    when = data.get("last_alert_ts")
    disarms = data.get("disarms", 0)  # not written by older versions
    if not isinstance(armed, bool):
        raise TypeError("'armed' is not true or false")
    if type(when) not in (int, float) or not math.isfinite(when) or when < 0:
        raise ValueError("'last_alert_ts' is not a time")
    if type(disarms) is not int or disarms < 0:
        raise ValueError("'disarms' is not a count")
    return State(armed=armed, last_alert_ts=float(when), disarms=disarms)


def _patiently(action: Callable):
    """Run `action`, trying again for a moment if the file is held open."""
    deadline = time.monotonic() + RETRY_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


class StateStore:
    """Reads/writes a State to a JSON file at `path`.

    Threads may share one store, and should: they then agree on the last known
    state while the file cannot be read."""

    def __init__(self, path: Path):
        self.path = path
        self.problem: str | None = None  # why the last read failed
        self.repaired: str | None = None  # why the last arm/disarm replaced the file
        self._last: State | None = None  # last state read or written
        self._ignore_mtime: int | None = None  # see start_disarmed
        self._thread_lock = threading.RLock()

    def load(self) -> State:
        """The state in the file, or the last known one if it cannot be read."""
        with self._thread_lock:
            try:
                if self.path.parent.exists():  # reading alone creates nothing
                    with self._file_lock():
                        return self._read()
                return self._read()
            except UNREADABLE as e:
                return self._keep(e)

    def save(self, state: State) -> None:
        with self._locked():
            self._write(state)

    def arm(self) -> State:
        return self._switch(True)

    def disarm(self) -> State:
        return self._switch(False)

    def record_alert(self, when: float | None = None) -> State:
        """Change the alert time only. Raises rather than write over a file that
        cannot be read."""
        with self._locked():
            state = self._read()
            state.last_alert_ts = when if when is not None else time.time()
            self._write(state)
            return state

    def release_if_armed(
        self, now: float, disarms: int, release: Callable[[], None]
    ) -> bool:
        """Call `release` and record the alert, unless spy was disarmed since
        the caller saw `disarms`. All under one lock, so a disarm comes either
        before (nothing is released) or after."""
        with self._thread_lock, ExitStack() as held:
            readable = False
            try:
                held.enter_context(self._locked())
                state = self._read()
                readable = True
            except UNREADABLE as e:  # without the lock nobody else can write either
                state = self._keep(e)
            if not state.armed or state.disarms > disarms:
                return False
            release()
            if readable:
                state.last_alert_ts = now
                try:
                    self._write(state)
                except OSError as e:
                    log.error("Cannot record the alert time: %s", e)
            return True

    def start_disarmed(self) -> None:
        """What `run` does: never start armed, even if the file cannot be
        written."""
        try:
            self.disarm()
        except OSError as e:
            log.error("Cannot write the state file, running disarmed: %s", e)
            with self._thread_lock:
                self._ignore_mtime = self._mtime()  # until someone rewrites it
                self._last = State()

    def _switch(self, armed: bool) -> State:
        """`arm` or `disarm`. These explicit commands also replace a file that
        cannot be read, after keeping a copy of it."""
        with self._locked():
            self.repaired = None
            try:
                state = self._read()
            except UNREADABLE as e:
                state = replace(self._last) if self._last else State()
                self._set_aside(e)
            state.armed = armed
            if not armed:
                state.disarms += 1
            self._write(state)
            return state

    @contextmanager
    def _file_lock(self):
        with file_lock(self.path.with_suffix(".lock"), LOCK_TIMEOUT_SECONDS):
            yield

    @contextmanager
    def _locked(self):
        """For changes: one thread and one process at a time."""
        with self._thread_lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._file_lock():
                yield

    def _read(self) -> State:
        """Caller holds the lock. Raises one of UNREADABLE."""
        try:
            if self.path.is_dir():
                raise ValueError("a folder is where the file should be")
            state = _parse(_patiently(lambda: self.path.read_text(encoding="utf-8")))
        except FileNotFoundError:
            if self._last is not None:
                raise ValueError("the file is gone") from None
            self.problem = None
            return State()  # never written: a first run
        if self._ignore_mtime is not None:
            if self._mtime() == self._ignore_mtime:
                state.armed = False
            else:
                self._ignore_mtime = None
        if self.problem is not None:
            log.info("State file can be read again")
        self.problem = None
        self._last = replace(state)
        return state

    def _write(self, state: State) -> None:
        """Caller holds the lock."""
        fd, tmp_path = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".spy-state-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(state), f)
                f.flush()
                os.fsync(f.fileno())  # not left empty by a power cut
            _patiently(lambda: os.replace(tmp_path, self.path))
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        self._last = replace(state)
        self._ignore_mtime = None
        self.problem = None

    def _keep(self, error: Exception) -> State:
        """Report an unreadable file once, and return the last known state."""
        state = replace(self._last) if self._last else State()
        reason = f"{type(error).__name__}: {error}"
        if reason != self.problem:  # once, not on every poll
            log.error(
                "State file cannot be read, staying %s: %s",
                "armed" if state.armed else "disarmed",
                reason,
                extra={"event": "tamper"},
            )
        self.problem = reason
        return state

    def _set_aside(self, error: Exception) -> None:
        reason = f"{type(error).__name__}: {error}"
        backup = self.path.with_name(self.path.name + ".bad")
        try:
            shutil.copyfile(self.path, backup)
            kept = f"copy kept as {backup.name}"
        except OSError:
            kept = "no copy could be kept"
        self.repaired = f"{reason}; {kept}"
        log.error(
            "State file was unreadable and is being replaced: %s",
            self.repaired,
            extra={"event": "tamper"},
        )

    def _mtime(self) -> int | None:
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None


def default_state_path() -> Path:
    from spy.config import app_data_dir

    return app_data_dir() / "state.json"
