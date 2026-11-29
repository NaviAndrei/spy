"""Alerts waiting to be emailed, kept on disk until the send succeeds.

Each alert is `<id>.json` plus an optional `<id>.png`. An alert is stored as
soon as it is detected, so quitting or losing the network doesn't lose it.
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from spy.capture import AlertDetails
from spy.config import app_data_dir

log = logging.getLogger("spy.outbox")

MAX_PENDING = 20
FIRST_RETRY_SECONDS = 30.0
MAX_RETRY_SECONDS = 600.0


@dataclass
class PendingAlert:
    alert_id: str
    details: AlertDetails
    created_ts: float
    next_attempt_ts: float
    attempts: int = 0


class Outbox:
    def __init__(self, directory: Path):
        self.directory = directory

    def add(
        self, details: AlertDetails, screenshot: Path | None, now: float, not_before: float
    ) -> PendingAlert:
        """Store an alert, taking ownership of the screenshot file."""
        alert = PendingAlert(uuid.uuid4().hex[:8], details, now, not_before)
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            if screenshot is not None:
                shutil.move(screenshot, self._png(alert.alert_id))
            self._write(alert)
        except Exception:
            # Nothing would ever send or delete what is left behind.
            _discard(screenshot, self._png(alert.alert_id),
                     self.directory / f"{alert.alert_id}.tmp")
            raise
        for old in self.pending()[:-MAX_PENDING]:
            log.warning("Too many pending alerts, dropping the oldest",
                        extra={"alert_id": old.alert_id})
            self.remove(old.alert_id)
        return alert

    def pending(self) -> list[PendingAlert]:
        """All stored alerts, oldest first."""
        alerts = []
        for path in self.directory.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                data["details"] = AlertDetails(**data["details"])
                alerts.append(PendingAlert(**data))
            except OSError:
                continue  # locked or just removed: try again next time
            except (ValueError, TypeError, KeyError) as e:
                log.warning("Setting aside unreadable pending alert %s and deleting "
                            "its screenshot: %s", path.name, e)
                # It can never be sent. Delete first: if that fails, the entry
                # is still .json and the next pass tries again.
                self._png(path.stem).unlink(missing_ok=True)
                path.replace(path.with_suffix(".bad"))
        return sorted(alerts, key=lambda a: a.created_ts)

    def count(self) -> int:
        """Read-only, so `status` can call it while the watcher is running."""
        return sum(1 for _ in self.directory.glob("*.json"))

    def next_due(self, now: float) -> PendingAlert | None:
        return next((a for a in self.pending() if a.next_attempt_ts <= now), None)

    def screenshot(self, alert_id: str) -> Path | None:
        path = self._png(alert_id)
        return path if path.is_file() else None

    def retry_later(self, alert: PendingAlert, now: float) -> None:
        alert.attempts += 1
        delay = FIRST_RETRY_SECONDS * 2 ** min(alert.attempts - 1, 10)
        alert.next_attempt_ts = now + min(delay, MAX_RETRY_SECONDS)
        self._write(alert)

    def remove(self, alert_id: str) -> None:
        # JSON first: without it the alert can no longer be sent.
        (self.directory / f"{alert_id}.json").unlink(missing_ok=True)
        self._png(alert_id).unlink(missing_ok=True)

    def _png(self, alert_id: str) -> Path:
        return self.directory / f"{alert_id}.png"

    def _write(self, alert: PendingAlert) -> None:
        path = self.directory / f"{alert.alert_id}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(alert)), encoding="utf-8")
        os.replace(tmp, path)


def _discard(*paths: Path | None) -> None:
    """Delete files that exist. A failure is logged, not raised, so it can't
    hide the error that led here."""
    for path in paths:
        if path is None:
            continue
        try:
            path.unlink(missing_ok=True)
        except OSError:
            log.warning("Could not delete %s", path.name)


def default_outbox_path() -> Path:
    return app_data_dir() / "pending"
