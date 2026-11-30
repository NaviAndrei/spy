"""Alerts waiting to be emailed, kept on disk until the send succeeds.

Each alert is `<id>.json` plus an optional `<id>.shot`. An alert is stored as
soon as it is detected, so quitting or losing the network doesn't lose it.

The details and the screenshot are encrypted for this Windows account
(spy.protect) and decrypted in memory only to send. If encryption fails the
alert is held in memory instead: nothing is written as plaintext, and a
restart loses it.

Retention: a screenshot is deleted after 7 days, an entry (queued, or set
aside as `.bad`) after 30. `purge` enforces it, so only while spy is running.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import tempfile
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from spy import protect
from spy.capture import AlertDetails
from spy.config import app_data_dir

log = logging.getLogger("spy.outbox")

MAX_PENDING = 20
FIRST_RETRY_SECONDS = 30.0
MAX_RETRY_SECONDS = 600.0
SCREENSHOT_RETENTION_SECONDS = 7 * 86400.0
RECORD_RETENTION_SECONDS = 30 * 86400.0

# Screenshots that versions before encryption wrote to the temp folder.
TEMP_PATTERN = "spy-alert-*.png"


class UnreadableAlert(Exception):
    """A stored alert that can never be sent."""


@dataclass
class PendingAlert:
    alert_id: str
    created_ts: float
    next_attempt_ts: float
    attempts: int = 0
    protected: str = ""  # encrypted details, base64; empty if held in memory


@dataclass
class _Held:
    """An alert that could not be encrypted. Never written to disk."""

    alert: PendingAlert
    details: AlertDetails
    screenshot: bytes | None


class Outbox:
    def __init__(self, directory: Path):
        self.directory = directory
        self._memory: dict[str, _Held] = {}

    def add(
        self, details: AlertDetails, screenshot: bytes | None, now: float, not_before: float
    ) -> PendingAlert:
        """Encrypt and store an alert."""
        alert = PendingAlert(uuid.uuid4().hex[:8], now, not_before)
        self._store(alert, details, screenshot)
        for old in self.pending()[:-MAX_PENDING]:
            log.warning("Too many pending alerts, dropping the oldest",
                        extra={"alert_id": old.alert_id})
            self.remove(old.alert_id)
        return alert

    def pending(self) -> list[PendingAlert]:
        """All stored alerts, oldest first. Nothing is decrypted here."""
        alerts = [held.alert for held in self._memory.values()]
        for path in self.directory.glob("*.json"):
            if path.stem in self._memory:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if "details" in data:  # written before encryption
                    alerts.append(self._encrypt_old_entry(path.stem, data))
                    continue
                alerts.append(PendingAlert(
                    path.stem,  # never trust a file name from inside the file
                    float(data["created_ts"]),
                    float(data["next_attempt_ts"]),
                    int(data["attempts"]),
                    str(data["protected"]),
                ))
            except OSError:
                continue  # locked or just removed: try again next time
            except (ValueError, TypeError, KeyError) as e:
                log.warning("Setting aside unreadable pending alert %s and deleting "
                            "its screenshot: %s", path.name, type(e).__name__)
                self.set_aside(path.stem)
        return sorted(alerts, key=lambda a: a.created_ts)

    def count(self) -> int:
        """Read-only, so `status` can call it while the watcher is running."""
        stored = {path.stem for path in self.directory.glob("*.json")}
        return len(stored | self._memory.keys())

    def next_due(self, now: float) -> PendingAlert | None:
        return next((a for a in self.pending() if a.next_attempt_ts <= now), None)

    def details(self, alert: PendingAlert) -> AlertDetails:
        """Decrypt one alert's details."""
        held = self._memory.get(alert.alert_id)
        if held is not None:
            return held.details
        try:
            blob = base64.b64decode(alert.protected, validate=True)
            return AlertDetails(**json.loads(protect.unprotect(blob)))
        except (protect.ProtectError, ValueError, TypeError) as e:
            raise UnreadableAlert(str(e)) from e

    def screenshot(self, alert_id: str) -> bytes | None:
        """The decrypted PNG, or None. One that cannot be decrypted is deleted,
        so the alert still goes out as text."""
        held = self._memory.get(alert_id)
        if held is not None:
            return held.screenshot
        path = self._shot(alert_id)
        if not path.is_file():
            return None
        try:
            return protect.unprotect(path.read_bytes())
        except protect.ProtectError as e:
            log.error("Screenshot cannot be decrypted, deleting it: %s", e,
                      extra={"alert_id": alert_id})
            _discard(path)
            return None

    def retry_later(self, alert: PendingAlert, now: float) -> None:
        alert.attempts += 1
        delay = FIRST_RETRY_SECONDS * 2 ** min(alert.attempts - 1, 10)
        alert.next_attempt_ts = now + min(delay, MAX_RETRY_SECONDS)
        # Not if it was erased while the send was running.
        if alert.alert_id not in self._memory and self._entry(alert.alert_id).is_file():
            self._write(alert)

    def remove(self, alert_id: str) -> None:
        self._memory.pop(alert_id, None)
        # JSON first: without it the alert can no longer be sent.
        self._entry(alert_id).unlink(missing_ok=True)
        self._shot(alert_id).unlink(missing_ok=True)
        self._old_png(alert_id).unlink(missing_ok=True)

    def set_aside(self, alert_id: str) -> None:
        """Keep an unsendable entry as `.bad`, without its screenshot."""
        self._memory.pop(alert_id, None)
        # Screenshot first: if that fails, the entry is still .json and the
        # next pass tries again.
        self._shot(alert_id).unlink(missing_ok=True)
        self._old_png(alert_id).unlink(missing_ok=True)
        entry = self._entry(alert_id)
        if entry.is_file():
            entry.replace(entry.with_suffix(".bad"))

    def purge(self, now: float) -> None:
        """Delete everything past its retention time. A file that can't be
        deleted is logged and tried again next time."""
        for alert in self.pending():
            age = now - alert.created_ts
            if age >= RECORD_RETENTION_SECONDS:
                self._expire_alert(alert.alert_id)
            elif age >= SCREENSHOT_RETENTION_SECONDS:
                self._expire_screenshot(alert.alert_id)

        # What no queued alert owns. A .bad file is a record; the rest are
        # screenshots or half-written files that nothing will ever send.
        leftovers = [(p, RECORD_RETENTION_SECONDS) for p in self.directory.glob("*.bad")]
        leftovers += [
            (p, SCREENSHOT_RETENTION_SECONDS)
            for pattern in ("*.shot", "*.png", "*.tmp")
            for p in self.directory.glob(pattern)
            if not self._entry(p.stem).is_file()
        ]
        leftovers += [(p, SCREENSHOT_RETENTION_SECONDS) for p in temp_leftovers()]
        for path, limit in leftovers:
            try:
                age = now - path.stat().st_mtime
            except OSError:
                continue
            if age >= limit:
                log.info("Deleting expired file %s", path.name)
                _discard(path)

    def _expire_alert(self, alert_id: str) -> None:
        log.warning("Unsent alert passed its retention time, deleting it",
                    extra={"alert_id": alert_id})
        self._memory.pop(alert_id, None)
        _discard(self._entry(alert_id), self._shot(alert_id), self._old_png(alert_id))

    def _expire_screenshot(self, alert_id: str) -> None:
        held = self._memory.get(alert_id)
        in_memory = held is not None and held.screenshot is not None
        if in_memory:
            held.screenshot = None
        files = [p for p in (self._shot(alert_id), self._old_png(alert_id)) if p.is_file()]
        _discard(*files)
        if in_memory or files:
            log.warning("Screenshot passed its retention time, deleted it",
                        extra={"alert_id": alert_id})

    def _store(
        self, alert: PendingAlert, details: AlertDetails, screenshot: bytes | None
    ) -> None:
        try:
            plain = json.dumps(asdict(details)).encode("utf-8")
            alert.protected = base64.b64encode(protect.protect(plain)).decode("ascii")
            shot = None if screenshot is None else protect.protect(screenshot)
        except protect.ProtectError as e:
            log.error("Encryption failed, keeping the alert in memory only: %s", e,
                      extra={"alert_id": alert.alert_id})
            alert.protected = ""
            self._memory[alert.alert_id] = _Held(alert, details, screenshot)
            return
        path = self._shot(alert.alert_id)
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            if shot is not None:
                path.with_suffix(".tmp").write_bytes(shot)
                os.replace(path.with_suffix(".tmp"), path)
            self._write(alert)
        except Exception:
            # Nothing would ever send or delete what is left behind.
            _discard(path, path.with_suffix(".tmp"))
            raise

    def _encrypt_old_entry(self, alert_id: str, data: dict) -> PendingAlert:
        """Convert a plaintext entry from an earlier version."""
        details = AlertDetails(**data["details"])
        alert = PendingAlert(
            alert_id,
            float(data["created_ts"]),
            float(data["next_attempt_ts"]),
            int(data["attempts"]),
        )
        png = self._old_png(alert_id)
        screenshot = png.read_bytes() if png.is_file() else None
        self._store(alert, details, screenshot)
        # Delete the plaintext whether the result went to disk or to memory.
        png.unlink(missing_ok=True)
        if alert_id in self._memory:
            self._entry(alert_id).unlink(missing_ok=True)
        log.info("Converted a plaintext queue entry", extra={"alert_id": alert_id})
        return alert

    def _entry(self, alert_id: str) -> Path:
        return self.directory / f"{alert_id}.json"

    def _shot(self, alert_id: str) -> Path:
        return self.directory / f"{alert_id}.shot"

    def _old_png(self, alert_id: str) -> Path:
        return self.directory / f"{alert_id}.png"

    def _write(self, alert: PendingAlert) -> None:
        path = self._entry(alert.alert_id)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(alert)), encoding="utf-8")
        os.replace(tmp, path)


def temp_leftovers() -> list[Path]:
    return list(Path(tempfile.gettempdir()).glob(TEMP_PATTERN))


def erasable_files(directory: Path) -> list[Path]:
    """Every file holding alert data: the queue folder and temp leftovers."""
    queued = [p for p in directory.rglob("*") if p.is_file()] if directory.is_dir() else []
    return queued + temp_leftovers()


def file_kind(path: Path) -> str:
    return {
        ".json": "queued alerts",
        ".shot": "screenshots",
        ".png": "screenshots",
        ".bad": "set-aside entries",
        ".tmp": "temporary files",
    }.get(path.suffix, "other files")


def erase(paths: list[Path]) -> tuple[list[Path], list[Path]]:
    """Overwrite with zeros, then delete. Returns (erased, failed).

    The overwrite is best effort: an SSD or a backup can still hold old copies.
    """
    erased, failed = [], []
    for path in paths:
        try:
            size = path.stat().st_size
            with path.open("r+b") as stream:
                stream.write(bytes(size))
                stream.flush()
                os.fsync(stream.fileno())
        except FileNotFoundError:
            continue
        except OSError:
            pass  # still try to delete it
        try:
            path.unlink(missing_ok=True)
        except OSError:
            failed.append(path)
        else:
            erased.append(path)
    return erased, failed


def _discard(*paths: Path) -> None:
    """Delete files that exist. A failure is logged, not raised, so it can't
    hide the error that led here or stop other work."""
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            log.warning("Could not delete %s", path.name)


def default_outbox_path() -> Path:
    return app_data_dir() / "pending"
