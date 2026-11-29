"""CPU and memory of the v1 watcher while armed and idle (NFR-05, NFR-06).

Run from the repository root: python -m spikes.perf_idle --seconds 600

It runs the real poll loop on a temporary state file with an arming delay that
never expires, so nothing is captured or sent. The tray event loop is not run.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import tempfile
import threading
import time
from ctypes import wintypes
from pathlib import Path

import PIL.Image  # noqa: F401  (loaded so memory matches the running app)
import pystray  # noqa: F401

from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.detector import get_default_detector
from spy.health import HealthReporter
from spy.outbox import Outbox
from spy.service import run_forever
from spy.state import StateStore


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
        (name, ctypes.c_size_t)
        for name in (
            "PeakWorkingSetSize",
            "WorkingSetSize",
            "QuotaPeakPagedPoolUsage",
            "QuotaPagedPoolUsage",
            "QuotaPeakNonPagedPoolUsage",
            "QuotaNonPagedPoolUsage",
            "PagefileUsage",
            "PeakPagefileUsage",
        )
    ]


def working_set_mb() -> tuple[float, float]:
    """Current and peak working set of this process."""
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi = ctypes.WinDLL("psapi")
    psapi.GetProcessMemoryInfo.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD
    ]
    counters = MemoryCounters(cb=ctypes.sizeof(MemoryCounters))
    psapi.GetProcessMemoryInfo(
        kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
    )
    return counters.WorkingSetSize / 2**20, counters.PeakWorkingSetSize / 2**20


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=600)
    seconds = parser.parse_args().seconds

    with tempfile.TemporaryDirectory() as folder:
        os.environ["APPDATA"] = folder  # nothing touches the real spy folder
        root = Path(folder)
        store = StateStore(root / "state.json")
        store.arm()
        cfg = Config(
            EmailConfig("a@example.com", "unused", "a@example.com"),
            DetectorConfig(),
            AlertConfig(arm_delay_seconds=1e9),
            path=root / "config.toml",
        )
        threading.Thread(
            target=run_forever,
            args=(
                get_default_detector(),
                store,
                cfg,
                Outbox(root / "pending"),
                HealthReporter(root / "health.json"),
            ),
            daemon=True,
        ).start()
        time.sleep(5)  # warm up
        cpu_start, wall_start = time.process_time(), time.monotonic()
        time.sleep(seconds)
        cpu = time.process_time() - cpu_start
        wall = time.monotonic() - wall_start
        current, peak = working_set_mb()
        captured = Outbox(root / "pending").count()
    percent = 100 * cpu / wall
    print(f"window s: {wall:.0f}")
    print(f"CPU s: {cpu:.2f} = {percent:.3f}% of one logical core")
    print(f"working set MB: {current:.1f}, peak {peak:.1f}")
    print(f"alerts captured: {captured}")
    print(f"NFR-05 (< 1%): {'PASS' if percent < 1 else 'FAIL'}")
    print(f"NFR-06 (< 150 MB): {'PASS' if peak < 150 else 'FAIL'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
