"""The v2 engine, behind `spy run --engine v2` (ADR-016): input while armed
becomes a sealed, encrypted incident in the local database, ready to be sent.
Sending it is not built yet.

Two threads do the work. The engine thread reads events, applies the rule, takes
the screenshot and stores the incident; it also cancels and releases. The
capture-and-seal thread does what touches the network or the chain: it looks up
the location and seals. A stalled lookup therefore delays neither the next
screenshot nor a disarm, and one sealing thread keeps chain order equal to
incident order.

`state.json` stays the armed state (ADR-016). The rule is fixed until the rule
engine replaces it (issue 19).
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Iterable
from dataclasses import asdict

from spy.capture import AlertDetails, local_details, locate, take_screenshot
from spy.config import Config
from spy.detector import Detector
from spy.events import SELF_SENSOR, Event, EventBus
from spy.health import HealthReporter
from spy.rules import BUILTIN_RULES
from spy.sensors.input import InputSensor
from spy.state import State, StateStore
from spy.store import Store, StoreError

log = logging.getLogger("spy.engine")

RULE = BUILTIN_RULES.rules[0]  # input while armed
# Far longer than a location lookup may take: an incident still `capturing` after
# this was lost on the way to the sealing thread.
STALE_SECONDS = 30.0


class Sealer:
    """The work of the capture-and-seal thread."""

    def __init__(self, db: Store):
        self.db = db
        self._jobs: queue.Queue[tuple[int, AlertDetails]] = queue.Queue()
        self._job: tuple[int, AlertDetails] | None = None  # kept until sealed

    def add(self, seq: int, details: AlertDetails) -> None:
        self._jobs.put((seq, details))

    def step(self, wait: float = 0.0) -> None:
        """Locate and seal one incident, if one arrives within `wait` seconds."""
        if self._job is None:
            try:
                seq, details = self._jobs.get(block=wait > 0, timeout=wait or None)
            except queue.Empty:
                return
            self._job = (seq, locate(details))
        seq, details = self._job
        # False for one cancelled meanwhile: it is sealed already.
        if self.db.seal_incident(seq, asdict(details)):
            log.info("Incident sealed", extra={"incident": seq})
        self._job = None


class Engine:
    """`step` takes an explicit `now`, so it can be tested without threads."""

    def __init__(
        self,
        bus: EventBus,
        db: Store,
        state_store: StateStore,
        cfg: Config,
        sealer: Sealer,
    ):
        self.bus = bus
        self.db = db
        self.state_store = state_store
        self.cfg = cfg
        self.sealer = sealer
        self._armed_since: float | None = None  # None while disarmed
        self._disarms: int | None = None  # disarm count at the last look
        self._alerted_at = 0.0  # in memory too, in case it cannot be stored
        self._latest_input = 0.0
        self._trigger: int | None = None  # the stored event of the latest input
        self._recovered = False
        self._events_failing = False

    @property
    def armed(self) -> bool:
        return self._armed_since is not None

    def recover(self) -> None:
        """Release what the last run left behind, sealed with what exists."""
        for seq, status, _ in self.db.pending_incidents():
            if status == "capturing":
                self.db.seal_incident(seq)
            self.db.queue_incident(seq)
            log.info("Incident recovered and queued", extra={"incident": seq})
        self.db.drop_cancelled_screenshots()

    def step(self, now: float, first: Event | None = None) -> None:
        events = [] if first is None else [first]
        while (event := self.bus.get()) is not None:
            events.append(event)
        for event in events:
            if event.type == RULE.match.type and event.ts > self._latest_input:
                self._latest_input, self._trigger = event.ts, None
        if not self._recovered:  # before anything new, so the chain stays in order
            self.recover()
            self._recovered = True

        state = self.state_store.load()
        if self._disarms is not None and state.disarms > self._disarms:
            self._on_disarmed()  # disarmed and armed again between two looks
        self._disarms = state.disarms
        if not state.armed:
            self._on_disarmed()
            # Only spy's own events are recorded while disarmed (FR-16).
            self._record(e for e in events if e.sensor == SELF_SENSOR)
            return
        if self._armed_since is None:
            self._armed_since = now
            log.info("Armed")

        fire = not self.db.pending_incidents() and self._fires(now, state)
        if fire:  # the screenshot comes before any other work (ADR-004)
            log.info("Activity detected, capturing incident")
            details = local_details()
            image = take_screenshot()
        self._record(events)
        if fire:
            self._create(now, details, image)
        self._release(now, state.disarms)

    def _fires(self, now: float, state: State) -> bool:
        """The fixed rule: input after the arming delay and newer than the last
        alert, outside the cooldown."""
        assert self._armed_since is not None
        in_memory = State(last_alert_ts=self._alerted_at).alerted_at(now)
        last = State(last_alert_ts=max(state.alerted_at(now), in_memory))
        ignore_until = self._armed_since + self.cfg.alert.arm_delay_seconds
        return self._latest_input > max(
            ignore_until, last.last_alert_ts
        ) and not last.in_cooldown(now, self.cfg.alert.cooldown_seconds)

    def _record(self, events: Iterable[Event]) -> None:
        for event in events:
            try:
                stored = self.db.create_event(
                    event.ts, event.sensor, event.type, event.attrs
                )
            except StoreError as e:  # never at the cost of the incident
                if not self._events_failing:
                    log.error("Event not stored: %s", e)
                self._events_failing = True
                continue
            self._events_failing = False
            if event.type == RULE.match.type and event.ts == self._latest_input:
                self._trigger = stored.id

    def _create(self, now: float, details: AlertDetails, image: bytes | None) -> None:
        incident = self.db.create_incident(
            RULE.id,
            RULE.severity,
            asdict(details),
            () if self._trigger is None else (self._trigger,),
            created_ts=int(now * 1000),
        )
        evidence = None
        if image is not None:
            try:
                evidence = self.db.add_evidence(incident.seq, image)
            except StoreError as e:  # the incident goes on as text only
                log.error("%s", e, extra={"incident": incident.seq})
        self.sealer.add(incident.seq, details)
        log.info(
            "Incident stored",
            extra={"incident": incident.seq, "screenshot": evidence is not None},
        )

    def _release(self, now: float, disarms: int) -> None:
        """Queue what has waited out the send delay: past the point of
        cancelling."""
        for seq, status, created_ts in self.db.pending_incidents():
            age = now - created_ts / 1000
            if status == "capturing":
                if age > STALE_SECONDS:
                    self.db.seal_incident(seq)
                continue
            # A negative age means the clock was set back: do not wait for it.
            if 0 <= age < self.cfg.alert.alert_delay_seconds:
                continue
            if self.state_store.release_if_armed(
                now, disarms, lambda seq=seq: self.db.queue_incident(seq)
            ):
                self._alerted_at = now
                log.info("Incident queued", extra={"incident": seq})
            else:
                self._on_disarmed()
                return

    def _on_disarmed(self) -> None:
        pending = self.db.pending_incidents()
        for seq, _, _ in pending:
            self.db.cancel_incident(seq)
            log.info("Incident cancelled by disarm", extra={"incident": seq})
        if pending:
            self.db.drop_cancelled_screenshots()
        if self._armed_since is not None:
            self._armed_since = None
            log.info("Disarmed")


def _seal_until(sealer: Sealer, interval: float, stop: threading.Event) -> None:
    failing = False
    while not stop.is_set():
        try:
            sealer.step(interval)
        except Exception:
            if not failing:  # once, not on every retry
                log.exception("Sealing failed")
            failing = True
            stop.wait(interval)
        else:
            failing = False


def run_engine(
    detector: Detector,
    state_store: StateStore,
    cfg: Config,
    db: Store,
    health: HealthReporter | None = None,
    stop: threading.Event | None = None,
) -> None:
    """Run the engine on this thread and seal on another, until `stop` is set.

    The sealing thread is a daemon and is never joined: a stalled lookup cannot
    hold up Quit. An incident cut off that way is sealed at the next start.
    """
    stop = stop or threading.Event()
    interval = cfg.detector.poll_interval_seconds
    bus = EventBus(lambda: state_store.load().armed)
    sealer = Sealer(db)
    engine = Engine(bus, db, state_store, cfg, sealer)
    threading.Thread(
        target=_seal_until,
        args=(sealer, interval, stop),
        name="capture-and-seal",
        daemon=True,
    ).start()
    bus.start([InputSensor(detector, interval)])
    log.info("Engine started")
    failing = False
    try:
        while not stop.is_set():
            if health is not None:
                health.beat()
                health.record_state(engine.armed, state_store.problem)
            first = bus.get(timeout=interval)  # wakes as soon as input is seen
            try:
                engine.step(time.time(), first)
            except Exception:
                if not failing:  # once, not on every poll
                    log.exception("Engine step failed")
                failing = True
            else:
                failing = False
    finally:
        stop.set()
        bus.stop()
