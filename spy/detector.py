"""Activity detection abstraction.

`Detector.last_activity_ts()` returns the epoch-seconds timestamp of the most
recent keyboard/mouse input the OS has observed anywhere in the session (not
just in our own process/window). The service loop compares this against the
moment it was armed to decide whether "new" activity has happened.

Kept as a small protocol so the polling/cooldown logic in service.py can be
unit-tested with a fake, without touching real OS input APIs.
"""
from __future__ import annotations

from typing import Protocol


class Detector(Protocol):
    def last_activity_ts(self) -> float:
        """Return epoch seconds of the last observed keyboard/mouse activity."""
        ...


class FakeDetector:
    """Test/dev double: reports whatever timestamp you set on it."""

    def __init__(self, initial_ts: float = 0.0):
        self._ts = initial_ts

    def bump(self, ts: float) -> None:
        self._ts = ts

    def last_activity_ts(self) -> float:
        return self._ts


def get_default_detector() -> Detector:
    """Pick the real OS detector for the current platform."""
    import sys

    if sys.platform == "win32":
        from spy.detector_windows import WindowsIdleDetector

        return WindowsIdleDetector()

    # Portable fallback for dev/testing on macOS/Linux: pynput listeners
    # tracking the last event timestamp.
    from spy.detector_pynput import PynputDetector

    return PynputDetector()
