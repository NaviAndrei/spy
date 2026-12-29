"""Sends the released incidents of the v2 store by mail, on its own thread.

A failed send is tried again after 30 s, doubling to 600 s; the attempts and the
next time are stored, so a restart keeps them. Every result goes to the audit
table. Only the exception type of a failure is stored or logged: its message can
quote addresses or other private text.

A send and its record are two steps. If spy stops after the mail server accepted
a message and before that is saved, the next start sends it again.
"""

from __future__ import annotations

import logging
import platform
import threading
import time
from dataclasses import replace

from spy.capture import AlertDetails
from spy.config import Config
from spy.health import HealthReporter
from spy.notifier import send_alert
from spy.outbox import FIRST_RETRY_SECONDS, MAX_RETRY_SECONDS
from spy.store import Delivery, Store, UnreadableRecordError

log = logging.getLogger("spy.delivery")


class Sender:
    """`step` takes an explicit `now`, so it can be tested without threads."""

    def __init__(
        self,
        cfg: Config,
        db: Store,
        health: HealthReporter | None = None,
        stop: threading.Event | None = None,
    ):
        self.cfg = cfg
        self.db = db
        self.health = health
        self.stop = stop or threading.Event()
        # A result not yet saved: saving it comes before any other send.
        self._unsaved: tuple[Delivery, float] | None = None

    def step(self, now: float) -> None:
        """At most one mail per step."""
        self._save()
        if self.stop.is_set():
            return
        row = next(
            (r for r in self.db.due_deliveries(now) if r.incident_seq is not None),
            None,
        )
        if row is None:
            return
        self._unsaved = (self._send(row, now), now)
        self._save()

    def _save(self) -> None:
        if self._unsaved is not None:
            self.db.record_delivery_result(*self._unsaved)
            self._unsaved = None

    def _send(self, row: Delivery, now: float) -> Delivery:
        """The delivery as it is after one attempt."""
        attempts = row.attempts + 1
        ctx = {"incident": row.incident_seq, "attempt": attempts}
        details, screenshot = self._content(row.incident_seq)
        started = time.monotonic()
        try:
            witness = self.db.witness(row.incident_seq)
            send_alert(self.cfg.email, details, screenshot, witness)
        except Exception as e:  # noqa: BLE001 - every failure is retried
            ctx["duration_ms"] = int((time.monotonic() - started) * 1000)
            ctx["error"] = type(e).__name__
            log.error("Failed to send incident email, will retry", extra=ctx)
            delay = FIRST_RETRY_SECONDS * 2 ** min(attempts - 1, 10)
            result = replace(
                row,
                attempts=attempts,
                next_attempt_ts=now + min(delay, MAX_RETRY_SECONDS),
                last_error=type(e).__name__,
            )
        else:
            ctx["duration_ms"] = int((time.monotonic() - started) * 1000)
            log.info("Incident email sent", extra=ctx)
            result = replace(
                row,
                state="sent",
                attempts=attempts,
                next_attempt_ts=None,
                sent_ts=now,
                last_error=None,
            )
        if self.health is not None:
            self.health.record_send(result.state == "sent")
        return result

    def _content(self, seq: int) -> tuple[AlertDetails, bytes | None]:
        """What can be read of the incident. The alert goes out even if nothing
        can: the store logs what was unreadable."""
        try:
            details = AlertDetails(**self.db.get_incident(seq).details)
        except (UnreadableRecordError, TypeError):  # TypeError: not stored
            created = self.db.created_ts(seq) / 1000
            details = AlertDetails(
                timestamp=time.strftime(
                    "%Y-%m-%d %H:%M:%S %Z", time.localtime(created)
                ),
                hostname=platform.node(),
                public_ip="unavailable",
                location="unavailable",
            )
        screenshot = None
        for evidence in self.db.list_evidence(seq):
            if evidence.deleted_ts is None:
                try:
                    screenshot = self.db.read_evidence(evidence.id)
                except UnreadableRecordError:
                    pass
        return details, screenshot


def _deliver_until(sender: Sender, interval: float) -> None:
    failing = False
    while not sender.stop.is_set():
        try:
            sender.step(time.time())
        except Exception:
            if not failing:  # once, not on every retry
                log.exception("Delivery step failed")
            failing = True
        else:
            failing = False
        sender.stop.wait(interval)


def start_delivery(
    cfg: Config,
    db: Store,
    health: HealthReporter | None,
    stop: threading.Event,
) -> None:
    """Send from the store on a daemon thread. It is never joined: a stalled
    send cannot hold up Quit, and its incident stays queued."""
    threading.Thread(
        target=_deliver_until,
        args=(Sender(cfg, db, health, stop), cfg.detector.poll_interval_seconds),
        name="delivery",
        daemon=True,
    ).start()
