"""Spikes S1 and S2 (issue 13): do lock, unlock and device notices reach a
hidden window without elevation, and what does a process see of its own
logon and logoff?

    .venv/Scripts/python.exe spikes/s1_s2_notices.py --seconds 600

While it runs, lock (Win+L) and unlock 10 times, and insert a USB device 10
times, some of them while locked. Arrivals within 3 s count as one insertion.
Only the device interface class is recorded, never a serial number.

Every session notice is logged by name, so logon, logoff, remote and console
changes show up too. A logoff or shutdown is also seen as the window messages
`WM_QUERYENDSESSION` and `WM_ENDSESSION`. To test logon and logoff, start the
script from the Startup folder (`--label startup`), sign out, sign in again
and read the log; the end-of-run summary is never written after a logoff.
`--label` is a free text tag written to the start line.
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
WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
ENDSESSION_CLOSEAPP = 0x1
ENDSESSION_CRITICAL = 0x40000000
ENDSESSION_LOGOFF = 0x80000000
WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8
WTS_NAMES = {
    0x1: "console connect",
    0x2: "console disconnect",
    0x3: "remote connect",
    0x4: "remote disconnect",
    0x5: "logon",
    0x6: "logoff",
    0x7: "lock",
    0x8: "unlock",
    0x9: "remote control",
    0xA: "session create",
    0xB: "session terminate",
}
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


def end_session_reason(lparam: int) -> str:
    flags = lparam & 0xFFFFFFFF
    if flags & ENDSESSION_LOGOFF:
        return "logoff"
    names = [
        name
        for bit, name in (
            (ENDSESSION_CLOSEAPP, "close app"),
            (ENDSESSION_CRITICAL, "critical"),
        )
        if flags & bit
    ]
    return "shutdown or restart" + (f" ({', '.join(names)})" if names else "")


def verdicts(counters: Counters) -> list[str]:
    """Pass conditions from issue 13. Locked and unlocked insertions both need
    at least one; the owner chooses how many of the 10 are locked."""
    unlocked = counters.insertions - counters.insertions_locked
    s1 = counters.locks >= 10 and counters.unlocks >= 10
    s2 = counters.insertions >= 10 and counters.insertions_locked >= 1 and unlocked >= 1
    return [
        f"S1 {'PASS' if s1 else 'NOT YET'}: locks={counters.locks} unlocks={counters.unlocks} (need 10 and 10)",
        (
            f"S2 {'PASS' if s2 else 'NOT YET'}: insertions={counters.insertions} "
            f"locked={counters.insertions_locked} unlocked={unlocked} (need 10, with both kinds)"
        ),
    ]


def _declare(user32, kernel32, wtsapi32) -> None:
    """ctypes assumes 32-bit values unless told otherwise."""
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    user32.DefWindowProcW.restype = LRESULT
    user32.DefWindowProcW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    user32.RegisterDeviceNotificationW.restype = wintypes.HANDLE
    user32.RegisterDeviceNotificationW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    user32.SetTimer.argtypes = [
        wintypes.HWND,
        ctypes.c_size_t,
        wintypes.UINT,
        ctypes.c_void_p,
    ]
    wtsapi32.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
    wtsapi32.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument(
        "--label", default="manual", help="free text tag for the start line"
    )
    args = parser.parse_args()
    seconds = args.seconds

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32")
    _declare(user32, kernel32, wtsapi32)
    counters = Counters()

    def on_message(hwnd, message, wparam, lparam):
        if message == WM_WTSSESSION_CHANGE and wparam in (
            WTS_SESSION_LOCK,
            WTS_SESSION_UNLOCK,
        ):
            counters.locked = wparam == WTS_SESSION_LOCK
            if counters.locked:
                counters.locks += 1
                record(f"lock {counters.locks}")
            else:
                counters.unlocks += 1
                record(f"unlock {counters.unlocks}")
        elif message == WM_WTSSESSION_CHANGE:
            # Logon, logoff, connect and disconnect: observed, not graded.
            record(f"session notice 0x{wparam:x} {WTS_NAMES.get(wparam, 'unknown')}")
        elif message == WM_QUERYENDSESSION:
            record(f"WM_QUERYENDSESSION {end_session_reason(lparam)}")
            return 1  # TRUE: do not hold up the logoff or shutdown
        elif message == WM_ENDSESSION:
            record(
                f"WM_ENDSESSION confirmed={bool(wparam)} {end_session_reason(lparam)}"
            )
            return 0
        elif message == WM_DEVICECHANGE and wparam == DBT_DEVICEARRIVAL and lparam:
            info = DeviceInterface.from_address(lparam)
            if info.devicetype == DBT_DEVTYP_DEVICEINTERFACE:
                now = time.monotonic()
                if now - counters.last_arrival > 3.0:
                    counters.insertions += 1
                    counters.insertions_locked += counters.locked
                    record(
                        f"insertion {counters.insertions} (locked: {counters.locked})"
                    )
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
        0,
        window_class.lpszClassName,
        "spy spike",
        0,
        0,
        0,
        0,
        0,
        None,
        None,
        window_class.hInstance,
        None,
    )
    if not window:
        raise ctypes.WinError(ctypes.get_last_error())

    session_ok = bool(
        wtsapi32.WTSRegisterSessionNotification(window, 0)
    )  # this session only
    wanted = DeviceInterface(ctypes.sizeof(DeviceInterface), DBT_DEVTYP_DEVICEINTERFACE)
    device_ok = bool(
        user32.RegisterDeviceNotificationW(
            window, ctypes.byref(wanted), DEVICE_NOTIFY_ALL_INTERFACE_CLASSES
        )
    )
    session_id = wintypes.DWORD()
    kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session_id))
    record(
        f"start: label={args.label} elevated={bool(shell32.IsUserAnAdmin())} "
        f"session id={session_id.value} "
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
        for line in verdicts(counters):
            record(line)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:  # a startup run has no console, so keep the reason in the log
        import traceback

        record("crashed: " + traceback.format_exc().replace("\n", " | "))
        raise
