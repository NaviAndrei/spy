"""Main background loop: while armed, watch for new activity and alert.

`Watcher.step` does one pass with an explicit `now`, so arming delay,
cancellation, cooldown and retries can be unit-tested with a FakeDetector
and temp directories, without real OS or network calls.

An alert goes through two stages: it is captured and stored in the outbox as
soon as activity is seen, then sent after `alert_delay_seconds` unless spy is
disarmed first.
"""
from __future__ import annotations

import logging
import time

from spy.capture import gather_details, take_screenshot
from spy.config import Config
from spy.detector import Detector
from spy.health import HealthReporter
from spy.logging_setup import expire_logs
from spy.notifier import send_alert
from spy.outbox import Outbox, PendingAlert, UnreadableAlert
from spy.state import StateStore

log = logging.getLogger("spy.service")

PURGE_INTERVAL_SECONDS = 60.0


class Watcher:
    def __init__(
        self,
        detector: Detector,
        store: StateStore,
        cfg: Config,
        outbox: Outbox,
        health: HealthReporter | None = None,
    ):
        self.detector = detector
        self.store = store
        self.cfg = cfg
        self.outbox = outbox
        self.health = health
        self._armed_since: float | None = None  # None while disarmed
        self._held: PendingAlert | None = None  # detected, still cancellable
        self._next_purge = 0.0  # so the first step purges

    def step(self, now: float) -> None:
        state = self.store.load()
        if not state.armed:
            self._on_disarmed()
        else:
            if self._armed_since is None:
                self._armed_since = now
                log.info("Armed")
            if (
                self._held is None
                and self._has_new_activity(now, state.last_alert_ts)
                and not state.in_cooldown(now, self.cfg.alert.cooldown_seconds)
            ):
                self._held = self._capture(now)
            if self._held is not None and now >= self._held.next_attempt_ts:
                self._held = None  # past the point of cancelling
                self.store.record_alert(now)
        if now >= self._next_purge:  # before sending: never send expired data
            self._next_purge = now + PURGE_INTERVAL_SECONDS
            self.outbox.purge(now)
            expire_logs(now)
        self._send_one_due(now)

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
        details = gather_details()
        screenshot = take_screenshot()
        alert = self.outbox.add(
            details, screenshot, now, not_before=now + self.cfg.alert.alert_delay_seconds
        )
        log.info(
            "Alert stored",
            extra={"alert_id": alert.alert_id, "screenshot": screenshot is not None},
        )
        return alert

    def _send_one_due(self, now: float) -> None:
        """At most one per step, so a backlog never stalls detection for long."""
        alert = self.outbox.next_due(now)
        if alert is None or (self._held and alert.alert_id == self._held.alert_id):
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


def run_forever(
    detector: Detector,
    store: StateStore,
    cfg: Config,
    outbox: Outbox,
    health: HealthReporter | None = None,
) -> None:
    """Poll indefinitely. A failing step is logged and retried."""
    watcher = Watcher(detector, store, cfg, outbox, health)
    log.info("Watcher started")
    failing = False
    while True:
        if health is not None:
            health.beat()
        try:
            watcher.step(time.time())
        except Exception:
            if not failing:  # once, not on every poll
                log.exception("Watcher step failed")
            failing = True
        else:
            failing = False
        time.sleep(cfg.detector.poll_interval_seconds)
