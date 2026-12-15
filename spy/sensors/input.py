"""Keyboard and mouse activity as `input.activity` events.

It only asks the existing detector when the last input happened. No key, button
or position is read (NFR-15).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable

from spy.detector import Detector
from spy.events import Event

log = logging.getLogger("spy.sensors.input")

STOP_TIMEOUT_SECONDS = 1.0


class InputSensor:
    name = "input"

    def __init__(self, detector: Detector, interval: float):
        self._detector = detector
        self._interval = interval
        self._seen = 0.0
        self._emit: Callable[[Event], None] | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, emit: Callable[[Event], None]) -> None:
        # Input made before the start is not news. A detector that cannot be
        # read fails here, where the caller can report it.
        self._seen = self._detector.last_activity_ts()
        self._emit = emit
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="input-sensor", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(STOP_TIMEOUT_SECONDS)
            self._thread = None

    def poll(self) -> None:
        """One event for each new input time, however often it is looked at."""
        ts = self._detector.last_activity_ts()
        if ts > self._seen and self._emit is not None:
            self._seen = ts
            self._emit(Event(ts, self.name, "input.activity"))

    def _run(self) -> None:
        failing = False
        while not self._stop.wait(self._interval):
            try:
                self.poll()
            except Exception as e:  # noqa: BLE001 - keep watching
                if not failing:  # once, not on every poll
                    log.error(
                        "Input sensor failed",
                        extra={"sensor": self.name, "error": type(e).__name__},
                    )
                failing = True
            else:
                failing = False
