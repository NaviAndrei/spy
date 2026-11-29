import sys

import pytest

from spy.detector_windows import WindowsIdleDetector

WRAP = 2**32
BOOT_EPOCH = 1000.0


class FakeUser32:
    def __init__(self, dw_time):
        self.dw_time = dw_time

    def GetLastInputInfo(self, info_ref):
        info_ref._obj.dwTime = self.dw_time
        return 1


class FakeKernel32:
    def __init__(self, ticks):
        self.ticks = ticks

    def GetTickCount64(self):
        return self.ticks


def make_detector(now_ticks, input_ticks):
    detector = object.__new__(WindowsIdleDetector)  # skip the real Win32 setup
    detector._user32 = FakeUser32(input_ticks % WRAP)
    detector._kernel32 = FakeKernel32(now_ticks)
    detector._boot_epoch = BOOT_EPOCH
    return detector


@pytest.mark.parametrize(
    "now_ticks, input_ticks",
    [
        (60_000, 50_000),  # no wrap yet
        (WRAP + 60_000, WRAP + 50_000),  # after one wrap
        (WRAP + 5_000, WRAP - 5_000),  # input before the wrap, read after it
        (3 * WRAP + 60_000, 3 * WRAP + 50_000),  # several wraps
    ],
)
def test_last_activity_survives_tick_wraparound(now_ticks, input_ticks):
    detector = make_detector(now_ticks, input_ticks)
    assert detector.last_activity_ts() == BOOT_EPOCH + input_ticks / 1000.0


@pytest.mark.skipif(sys.platform != "win32", reason="needs the Win32 API")
def test_real_detector_reports_a_past_timestamp():
    import time

    detector = WindowsIdleDetector()
    assert detector.last_activity_ts() <= time.time() + 1.0
