"""Windows keyboard/mouse activity detector using GetLastInputInfo.

This is the primary, most reliable signal on Windows: it reflects the last
tick-count at which *any* input (keyboard or mouse, system-wide) was
received, regardless of which window has focus, and needs no special
permissions. It does NOT see input on the secure desktop (lock screen /
UAC prompt) -- that's an OS security boundary, documented in the README.
"""
from __future__ import annotations

import ctypes
import time
from ctypes import wintypes


class LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


class WindowsIdleDetector:
    """Detector backed by user32!GetLastInputInfo."""

    def __init__(self):
        self._user32 = ctypes.windll.user32
        self._kernel32 = ctypes.windll.kernel32
        # Anchor mapping between GetTickCount() (ms since boot) and wall-clock
        # time, so we can convert dwTime (also ms since boot) to epoch seconds.
        self._boot_epoch = time.time() - (self._kernel32.GetTickCount64() / 1000.0)

    def last_activity_ts(self) -> float:
        info = LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if not self._user32.GetLastInputInfo(ctypes.byref(info)):
            # Fall back to "now" if the API call fails for any reason --
            # better to occasionally over-trigger than to silently detect
            # nothing at all.
            return time.time()
        return self._boot_epoch + (info.dwTime / 1000.0)
