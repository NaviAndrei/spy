"""Spike S4: time 50 full multi-monitor screenshots using spy's own capture code.

Run from the repository root: python -m spikes.s4_screenshot
Each image is deleted at once; only sizes and timings are printed.
"""
from __future__ import annotations

import math
import statistics
import tempfile
import time
from pathlib import Path

import mss

from spy.capture import take_screenshot

RUNS = 50
LIMIT_MS = 800.0


def percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    return ordered[math.ceil(fraction * len(ordered)) - 1]


def main() -> int:
    with mss.mss() as sct:
        virtual, monitors = sct.monitors[0], sct.monitors[1:]
    sizes_text = ", ".join(f"{m['width']}x{m['height']}" for m in monitors)
    print(f"monitors: {len(monitors)} ({sizes_text})")
    print(f"virtual screen: {virtual['width']}x{virtual['height']}")
    times: list[float] = []
    sizes: list[int] = []
    cpu_before = time.process_time()
    with tempfile.TemporaryDirectory() as folder:
        for number in range(RUNS):
            path = Path(folder) / f"{number}.png"
            started = time.perf_counter()
            result = take_screenshot(path)
            elapsed = (time.perf_counter() - started) * 1000
            if result is not None:
                times.append(elapsed)
                sizes.append(path.stat().st_size)
                path.unlink()
    cpu_ms = (time.process_time() - cpu_before) * 1000 / RUNS
    print(f"succeeded: {len(times)}/{RUNS}")
    if not times:
        return 1
    p95 = percentile(times, 0.95)
    print(
        f"ms: min {min(times):.0f}, median {statistics.median(times):.0f}, "
        f"p95 {p95:.0f}, max {max(times):.0f}"
    )
    print(f"CPU ms per capture: {cpu_ms:.0f}")
    print(f"PNG KB: min {min(sizes) / 1024:.0f}, max {max(sizes) / 1024:.0f}")
    passed = len(times) == RUNS and p95 < LIMIT_MS
    print(f"S4 (p95 < {LIMIT_MS:.0f} ms): {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
