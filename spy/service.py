"""Main background loops: while armed, watch for new activity and alert.

Two threads share the queue. The `Watcher` detects input, stores a screenshot at
once and handles cancelling; it never touches the network. The `Sender` looks up
the location, sends mail and expires old data, so a stalled network cannot delay
the next screenshot or a disarm.

An alert is captured and stored as soon as activity is seen, then released after
`alert_delay_seconds` unless spy is disarmed first. Each class has a `step` with
an explicit `now`, so it can be tested without real OS or network calls.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

from spy.capture import local_details, locate, take_screenshot
from spy.config import Config
from spy.detector import Detector
from spy.health import HealthReporter
from spy.logging_setup import expire_logs
from spy.notifier import send_alert
from spy.outbox import Outbox, PendingAlert, UnreadableAlert
from spy.state import State, StateStore

log = logging.getLogger("spy.service")

PURGE_INTERVAL_SECONDS = 60.0


class Watcher:
    def __init__(
        self,
        detector: Detector,
        store: StateStore,
        cfg: Config,
        outbox: Outbox,
    ):
        self.detector = detector
        self.store = store
        self.cfg = cfg
        self.outbox = outbox
        self._armed_since: float | None = None  # None while disarmed
        self._held: PendingAlert | None = None  # detected, still cancellable
        self._disarms: int | None = None  # disarm count at the last look
        self._alerted_at = 0.0  # in memory too, in case it cannot be stored

    @property
    def armed(self) -> bool:
        return self._armed_since is not None

    def step(self, now: float) -> None:
        state = self.store.load()
        if self._disarms is not None and state.disarms > self._disarms:
            self._on_disarmed()  # disarmed and armed again between two looks
        self._disarms = state.disarms
        if not state.armed:
            self._on_disarmed()
        else:
            if self._armed_since is None:
                self._armed_since = now
                log.info("Armed")
            in_memory = State(last_alert_ts=self._alerted_at).alerted_at(now)
            last = State(last_alert_ts=max(state.alerted_at(now), in_memory))
            if (
                self._held is None
                and self._has_new_activity(now, last.last_alert_ts)
                and not last.in_cooldown(now, self.cfg.alert.cooldown_seconds)
            ):
                self._held = self._capture(now)
            if self._held is not None and now >= self._held.next_attempt_ts:
                self._release(now, state.disarms)

    def _release(self, now: float, disarms: int) -> None:
        """Past the point of cancelling. Only this thread releases, and only if
        spy was not disarmed meanwhile, for instance during the capture."""
        assert self._held is not None
        alert_id = self._held.alert_id
        if self.store.release_if_armed(
            now, disarms, lambda: self.outbox.release(alert_id)
        ):
            self._held = None
            self._alerted_at = now
        else:
            self._on_disarmed()

    def _on_disarmed(self) -> None:
        if self._held is not None:
            self.outbox.remove(self._held.alert_id)
            log.info("Alert cancelled by disarm", extra={"alert_id": self._held.alert_id})
            self._held = None
        if self._armed_since is not None:
            self._armed_since = None
            log.info("Disarmed")

    def _has_new_activity(self, now: float, last_alert_ts: float) -> bool:
        """Input after the arming delay and newer than the last alert, so one
        input event alerts only once."""
        assert self._armed_since is not None
        ignore_until = self._armed_since + self.cfg.alert.arm_delay_seconds
        return self.detector.last_activity_ts() > max(ignore_until, last_alert_ts)

    def _capture(self, now: float) -> PendingAlert:
        log.info("Activity detected, capturing alert")
        details = local_details()
        screenshot = take_screenshot()
        # Stored before anything touches the network.
        alert = self.outbox.add(
            details,
            screenshot,
            now,
            not_before=now + self.cfg.alert.alert_delay_seconds,
            cancellable=True,
            needs_location=True,
        )
        log.info(
            "Alert stored",
            extra={"alert_id": alert.alert_id, "screenshot": screenshot is not None},
        )
        return alert


class Sender:
    """Everything slow. Starts nothing new once `stop` is set."""

    def __init__(
        self,
        cfg: Config,
        outbox: Outbox,
        health: HealthReporter | None = None,
        stop: threading.Event | None = None,
    ):
        self.cfg = cfg
        self.outbox = outbox
        self.health = health
        self.stop = stop or threading.Event()
        self._next_purge = 0.0  # so the first step purges

    def step(self, now: float) -> None:
        if now >= self._next_purge:  # before sending: never send expired data
            self._next_purge = now + PURGE_INTERVAL_SECONDS
            self.outbox.purge(now)
            expire_logs(now)
        if not self.stop.is_set():
            self._locate_one()
        if not self.stop.is_set():
            self._send_one_due(now)

    def _locate_one(self) -> None:
        alert = self.outbox.awaiting_location()
        if alert is None:
            return
        details = None
        try:
            details = locate(self.outbox.details(alert))
        except UnreadableAlert:
            pass  # sending will report it and set it aside
        finally:  # whatever happened, the alert must not wait for ever
            self.outbox.set_location(alert.alert_id, details)

    def _send_one_due(self, now: float) -> None:
        """At most one per step, so new alerts get their location in between."""
        alert = self.outbox.next_due(now)
        if alert is None:
            return
        ctx = {"alert_id": alert.alert_id, "attempt": alert.attempts + 1}
        try:
            details = self.outbox.details(alert)
        except UnreadableAlert as e:
            log.error("Stored alert cannot be decrypted (damaged, or from another "
                      "Windows account), setting it aside: %s", e, extra=ctx)
            self.outbox.set_aside(alert.alert_id)
            return
        started = time.monotonic()
        try:
            send_alert(self.cfg.email, details, self.outbox.screenshot(alert.alert_id))
        except Exception:
            ctx["duration_ms"] = int((time.monotonic() - started) * 1000)
            log.exception("Failed to send alert email, will retry", extra=ctx)
            self.outbox.retry_later(alert, now)
            sent = False
        else:
            ctx["duration_ms"] = int((time.monotonic() - started) * 1000)
            log.info("Alert email sent", extra=ctx)
            self.outbox.remove(alert.alert_id)
            sent = True
        if self.health is not None:
            self.health.record_send(sent)


def _repeat(
    name: str,
    step: Callable[[float], None],
    interval: float,
    stop: threading.Event,
    before: Callable[[], None] | None = None,
) -> None:
    """Call `step` until `stop` is set. A failing step is logged and retried."""
    log.info("%s started", name)
    failing = False
    while not stop.is_set():
        if before is not None:
            before()
        try:
            step(time.time())
        except Exception:
            if not failing:  # once, not on every poll
                log.exception("%s step failed", name)
            failing = True
        else:
            failing = False
        stop.wait(interval)


def start_sender(
    cfg: Config,
    outbox: Outbox,
    health: HealthReporter | None,
    stop: threading.Event,
) -> None:
    """Send the v1 queue and expire old data, on a daemon thread."""
    sender = Sender(cfg, outbox, health, stop)
    threading.Thread(
        target=_repeat,
        args=("Sender", sender.step, cfg.detector.poll_interval_seconds, stop),
        name="sender",
        daemon=True,
    ).start()


def run_forever(
    detector: Detector,
    store: StateStore,
    cfg: Config,
    outbox: Outbox,
    health: HealthReporter | None = None,
    stop: threading.Event | None = None,
) -> None:
    """Watch on this thread and send on another, until `stop` is set.

    The sender is a daemon thread and is never joined: a stalled network call
    cannot hold up Quit. An alert cut off that way stays queued.
    """
    stop = stop or threading.Event()
    interval = cfg.detector.poll_interval_seconds
    watcher = Watcher(detector, store, cfg, outbox)
    start_sender(cfg, outbox, health, stop)

    def report() -> None:
        health.beat()
        health.record_state(watcher.armed, store.problem)

    try:
        _repeat("Watcher", watcher.step, interval, stop,
                before=None if health is None else report)
    finally:
        stop.set()  # without a watcher there is nothing left to send for
