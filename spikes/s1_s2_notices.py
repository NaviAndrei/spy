"""Spikes S1 and S2: do lock, unlock and device notices reach a hidden window
without elevation?

    .venv/Scripts/python.exe spikes/s1_s2_notices.py --seconds 600

While it runs, lock (Win+L) and unlock 10 times, and insert a USB device 10
times, some of them while locked. Arrivals within 3 s count as one insertion.
Only the device interface class is recorded, never a serial number.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import time
from ctypes import wintypes
from pathlib import Path

WM_TIMER = 0x0113
WM_DEVICECHANGE = 0x0219
WM_WTSSESSION_CHANGE = 0x02B1
WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8
DBT_DEVICEARRIVAL = 0x8000
DBT_DEVTYP_DEVICEINTERFACE = 0x5
DEVICE_NOTIFY_ALL_INTERFACE_CLASSES = 0x4
LOG = Path(os.environ["APPDATA"]) / "spy" / "spike-s1-s2.log"

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(
    LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
)


class WindowClass(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class Guid(ctypes.Structure):
    _fields_ = [
        ("d1", wintypes.DWORD),
        ("d2", wintypes.WORD),
        ("d3", wintypes.WORD),
        ("d4", ctypes.c_ubyte * 8),
    ]


class DeviceInterface(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("devicetype", wintypes.DWORD),
        ("reserved", wintypes.DWORD),
        ("classguid", Guid),
        ("name", wintypes.WCHAR * 1),
    ]


class Counters:
    def __init__(self) -> None:
        self.locks = self.unlocks = self.insertions = self.insertions_locked = 0
        self.locked = False
        self.last_arrival = 0.0


def record(text: str) -> None:
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}"
    print(line, flush=True)
    with LOG.open("a", encoding="utf-8") as stream:
        stream.write(line + "\n")


def _declare(user32, kernel32, wtsapi32) -> None:
    """ctypes assumes 32-bit values unless told otherwise."""
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    user32.DefWindowProcW.restype = LRESULT
    user32.DefWindowProcW.argtypes = [
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.RegisterDeviceNotificationW.restype = wintypes.HANDLE
    user32.RegisterDeviceNotificationW.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD
    ]
    user32.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t, wintypes.UINT, ctypes.c_void_p]
    wtsapi32.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
    wtsapi32.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=600)
    seconds = parser.parse_args().seconds

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32")
    _declare(user32, kernel32, wtsapi32)
    counters = Counters()

    def on_message(hwnd, message, wparam, lparam):
        if message == WM_WTSSESSION_CHANGE and wparam in (WTS_SESSION_LOCK, WTS_SESSION_UNLOCK):
            counters.locked = wparam == WTS_SESSION_LOCK
            if counters.locked:
                counters.locks += 1
                record(f"lock {counters.locks}")
            else:
                counters.unlocks += 1
                record(f"unlock {counters.unlocks}")
        elif message == WM_DEVICECHANGE and wparam == DBT_DEVICEARRIVAL and lparam:
            info = DeviceInterface.from_address(lparam)
            if info.devicetype == DBT_DEVTYP_DEVICEINTERFACE:
                now = time.monotonic()
                if now - counters.last_arrival > 3.0:
                    counters.insertions += 1
                    counters.insertions_locked += counters.locked
                    record(f"insertion {counters.insertions} (locked: {counters.locked})")
                counters.last_arrival = now
                record(f"  interface class {info.classguid.d1:08x}")
        elif message == WM_TIMER:
            user32.PostQuitMessage(0)
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    window_class = WindowClass()
    window_class.lpfnWndProc = WNDPROC(on_message)
    window_class.hInstance = kernel32.GetModuleHandleW(None)
    window_class.lpszClassName = "SpySpikeNotices"
    if not user32.RegisterClassW(ctypes.byref(window_class)):
        raise ctypes.WinError(ctypes.get_last_error())
    window = user32.CreateWindowExW(
        0, window_class.lpszClassName, "spy spike", 0, 0, 0, 0, 0,
        None, None, window_class.hInstance, None,
    )
    if not window:
        raise ctypes.WinError(ctypes.get_last_error())

    session_ok = bool(wtsapi32.WTSRegisterSessionNotification(window, 0))  # this session only
    wanted = DeviceInterface(ctypes.sizeof(DeviceInterface), DBT_DEVTYP_DEVICEINTERFACE)
    device_ok = bool(
        user32.RegisterDeviceNotificationW(
            window, ctypes.byref(wanted), DEVICE_NOTIFY_ALL_INTERFACE_CLASSES
        )
    )
    record(
        f"start: elevated={bool(shell32.IsUserAnAdmin())} "
        f"session registration={session_ok} device registration={device_ok} seconds={seconds}"
    )
    user32.SetTimer(window, 1, seconds * 1000, None)
    message = wintypes.MSG()
    try:
        while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(message))
            user32.DispatchMessageW(ctypes.byref(message))
    finally:
        wtsapi32.WTSUnRegisterSessionNotification(window)
        record(
            f"end: locks={counters.locks} unlocks={counters.unlocks} "
            f"insertions={counters.insertions} of which locked={counters.insertions_locked}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
