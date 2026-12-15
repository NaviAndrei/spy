"""The event every sensor produces, the sensor contract and the bounded queue
between sensors and the engine.

Sensors run on their own threads and call `EventBus.emit`, which never blocks.
The engine takes events with `EventBus.get`. Event attributes are untrusted text:
they are carried as data and never logged.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Protocol

log = logging.getLogger("spy.events")

QUEUE_SIZE = 10_000
DROP_REPORT_INTERVAL_SECONDS = 60.0

# spy's own events (tamper, dropped events) are kept while disarmed too. Every
# other sensor observes the user, so its events count only while armed (FR-16).
SELF_SENSOR = "self"


@dataclass(frozen=True)
class Event:
    ts: float  # epoch seconds
    sensor: str  # input | session | device | process | self
    type: str  # e.g. input.activity
    attrs: Mapping[str, str] = field(default_factory=dict)  # untrusted text

    def __post_init__(self) -> None:
        # A read-only copy: a sensor reusing its dict cannot change a queued event.
        object.__setattr__(self, "attrs", MappingProxyType(dict(self.attrs)))


class Sensor(Protocol):
    name: str

    def start(self, emit: Callable[[Event], None]) -> None: ...

    def stop(self) -> None: ...


@dataclass(frozen=True)
class SensorStatus:
    name: str
    ok: bool
    error: str | None = None  # the error class only: a message could name the user


class EventBus:
    """Runs the sensors and holds their events, at most `maxsize` at a time.

    Events that do not fit are counted. Once the reader has made room, `get`
    hands out one `self.dropped` event with the count, and at most one in each
    `report_interval`, so a flood cannot turn into a flood of reports.
    """

    def __init__(
        self,
        is_armed: Callable[[], bool],
        maxsize: int = QUEUE_SIZE,
        report_interval: float = DROP_REPORT_INTERVAL_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        self._is_armed = is_armed
        self._report_interval = report_interval
        self._clock = clock
        self._queue: queue.Queue[Event] = queue.Queue(maxsize)
        self._lock = threading.Lock()  # for the four fields below
        self._dropped = 0
        self._room_since_drop = False
        self._next_report = 0.0
        self._stopped = False
        self._running: list[Sensor] = []
        self._status: list[SensorStatus] = []

    def start(self, sensors: Iterable[Sensor]) -> None:
        """Start each sensor. One that fails is noted and the others still start."""
        for sensor in sensors:
            try:
                sensor.start(self.emit)
            except Exception as e:  # noqa: BLE001 - any sensor, any failure
                error = type(e).__name__
                log.error(
                    "Sensor failed to start",
                    extra={"sensor": sensor.name, "error": error},
                )
                self._status.append(SensorStatus(sensor.name, False, error))
            else:
                self._running.append(sensor)
                self._status.append(SensorStatus(sensor.name, True))

    def status(self) -> tuple[SensorStatus, ...]:
        return tuple(self._status)

    def stop(self) -> None:
        """Stop the sensors and accept nothing more. Queued events stay readable,
        and a second call does nothing."""
        with self._lock:
            self._stopped = True
        running, self._running = self._running, []
        for sensor in running:
            try:
                sensor.stop()
            except Exception as e:  # noqa: BLE001 - the others must still stop
                log.error(
                    "Sensor failed to stop",
                    extra={"sensor": sensor.name, "error": type(e).__name__},
                )

    def emit(self, event: Event) -> None:
        """Queue an event without ever blocking the sensor."""
        if event.sensor != SELF_SENSOR and not self._is_armed():
            return
        with self._lock:
            if self._stopped:
                return
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                if not self._dropped:
                    self._room_since_drop = False
                self._dropped += 1

    def get(self, timeout: float = 0.0) -> Event | None:
        """The next event, or None if none arrived within `timeout` seconds."""
        report = self._drop_report()
        if report is not None:
            return report
        try:
            if timeout > 0:
                event = self._queue.get(timeout=timeout)
            else:
                event = self._queue.get_nowait()
        except queue.Empty:
            return None
        with self._lock:
            self._room_since_drop = True
        return event

    def _drop_report(self) -> Event | None:
        """Handed out beside the queue, so it takes no place from a real event."""
        now = self._clock()
        with self._lock:
            if not (self._dropped and self._room_since_drop):
                return None
            if now < self._next_report:
                return None
            count, self._dropped = self._dropped, 0
            self._next_report = now + self._report_interval
        log.warning("Events dropped, the queue was full", extra={"count": count})
        return Event(now, SELF_SENSOR, "self.dropped", {"count": str(count)})
