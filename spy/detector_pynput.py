"""Portable keyboard/mouse activity detector using pynput listeners.

Used as the detector on non-Windows platforms (dev/testing on macOS/Linux).
Not used on Windows, where GetLastInputInfo (detector_windows.py) is more
reliable and lighter weight.
"""
from __future__ import annotations

import threading
import time

from pynput import keyboard, mouse


class PynputDetector:
    def __init__(self):
        self._lock = threading.Lock()
        self._last_ts = time.time()

        self._kb_listener = keyboard.Listener(on_press=self._on_event)
        self._mouse_listener = mouse.Listener(
            on_move=self._on_event, on_click=self._on_event, on_scroll=self._on_event
        )
        self._kb_listener.start()
        self._mouse_listener.start()

    def _on_event(self, *_args, **_kwargs) -> None:
        with self._lock:
            self._last_ts = time.time()

    def last_activity_ts(self) -> float:
        with self._lock:
            return self._last_ts

    def stop(self) -> None:
        self._kb_listener.stop()
        self._mouse_listener.stop()
