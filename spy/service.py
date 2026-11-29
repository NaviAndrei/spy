"""Main background loop: while armed, watch for new activity and alert.

Split into a pure, testable step function (`check_once`) plus a thin
`run_forever` loop, so the trigger/cooldown logic can be exercised with a
FakeDetector and a tmp-path StateStore without any real OS or network calls.
"""
from __future__ import annotations

import logging
import tempfile
import time
from pathlib import Path

from spy.capture import gather_details, take_screenshot
from spy.config import Config
from spy.detector import Detector
from spy.notifier import send_alert
from spy.state import StateStore

log = logging.getLogger("spy.service")


def check_once(
    detector: Detector,
    store: StateStore,
    cfg: Config,
    armed_since: float,
    now: float | None = None,
) -> bool:
    """Run one detection step. Returns True if an alert was sent.

    `armed_since` is the timestamp the service most recently observed the
    state becoming armed -- only activity *after* that moment counts, so
    re-arming doesn't immediately fire on stale input history. Activity also
    has to be newer than the last alert, so one input event alerts only once.
    """
    now = now if now is not None else time.time()
    state = store.load()
    if not state.armed:
        return False

    last_activity = detector.last_activity_ts()
    if last_activity <= max(armed_since, state.last_alert_ts):
        return False  # no new activity since arming or the last alert

    if state.in_cooldown(now, cfg.alert.cooldown_seconds):
        return False  # suppressed by cooldown

    _fire_alert(cfg, now)
    store.record_alert(now)
    return True


def _fire_alert(cfg: Config, now: float) -> None:
    details = gather_details()
    shot_path = Path(tempfile.gettempdir()) / f"spy-alert-{int(now)}.png"
    screenshot = take_screenshot(shot_path)
    try:
        send_alert(cfg.email, details, screenshot)
        log.info("Alert email sent (host=%s ip=%s)", details.hostname, details.public_ip)
    except Exception:
        log.exception("Failed to send alert email")
    finally:
        if screenshot is not None and screenshot.is_file():
            screenshot.unlink(missing_ok=True)


def run_forever(detector: Detector, store: StateStore, cfg: Config) -> None:
    """Poll indefinitely, tracking arm transitions to reset `armed_since`."""
    was_armed = False
    armed_since = time.time()

    while True:
        state = store.load()
        if state.armed and not was_armed:
            # Just got armed (by another process, e.g. `spy arm` or the tray
            # icon) -- start the activity clock from now.
            armed_since = time.time()
            log.info("Armed.")
        elif not state.armed and was_armed:
            log.info("Disarmed.")
        was_armed = state.armed

        check_once(detector, store, cfg, armed_since)
        time.sleep(cfg.detector.poll_interval_seconds)
