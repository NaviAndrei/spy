"""The monitoring notice, with a stand-in for Tk so no window opens."""
import sys
from types import SimpleNamespace

import pytest

from spy import banner, tray
from spy.detector import FakeDetector
from spy.state import StateStore


class FakeRoot:
    """Runs scheduled callbacks one by one, letting the test act in between."""

    def __init__(self, steps):
        self.steps = list(steps)
        self.visible = True
        self.history = []
        self.queue = []

    def withdraw(self):
        self.visible = False

    def deiconify(self):
        self.visible = True

    def after(self, _ms, callback):
        self.queue.append(callback)

    def mainloop(self):
        while self.queue:
            self.history.append(self.visible)
            if self.steps:
                self.steps.pop(0)()
            self.queue.pop(0)()

    def destroy(self):
        self.queue.clear()

    def winfo_screenwidth(self):
        return 1920

    def winfo_reqwidth(self):
        return 900

    def __getattr__(self, _name):
        return lambda *args, **kwargs: None


def fake_tk(monkeypatch, root, labels):
    def label(_root, **options):
        labels.append(options["text"])
        return SimpleNamespace(pack=lambda: None)

    monkeypatch.setitem(sys.modules, "tkinter", SimpleNamespace(Tk=lambda: root, Label=label))


def make_banner(tmp_path, detector=None):
    store = StateStore(tmp_path / "state.json")
    return banner.Banner(store, detector or FakeDetector(), 10.0)


def test_notice_appears_on_activity_and_stays_until_disarm(tmp_path, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(banner.time, "time", lambda: now[0])
    detector = FakeDetector()
    notice = make_banner(tmp_path, detector)
    root = FakeRoot([
        notice.store.arm,  # armed, no input yet
        lambda: detector.bump(1005.0),  # input during the arming delay
        lambda: detector.bump(1011.0),  # input after it
        lambda: now.__setitem__(0, 1100.0),  # nothing new
        notice.store.disarm,
        lambda: (now.__setitem__(0, 2000.0), notice.store.arm()),  # old input
        lambda: detector.bump(2020.0),
        notice._stop.set,
    ])
    labels = []
    fake_tk(monkeypatch, root, labels)

    notice._run()

    # history[i] is the visibility before step i runs.
    assert root.history == [False, False, False, True, True, False, False, True]
    assert labels == [banner.NOTICE]


def test_detector_failure_is_logged_and_the_notice_recovers(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(banner.time, "time", lambda: 1000.0)
    detector = FakeDetector(2000.0)
    notice = make_banner(tmp_path, detector)
    working = detector.last_activity_ts

    def broken():
        raise OSError("no input info")

    def arm_broken():
        detector.last_activity_ts = broken
        notice.store.arm()

    root = FakeRoot([
        arm_broken,
        lambda: setattr(detector, "last_activity_ts", working),
        notice._stop.set,
    ])
    fake_tk(monkeypatch, root, [])

    notice._run()

    assert root.history == [False, False, True]
    assert "Could not update the monitoring notice" in caplog.text


def test_notice_says_what_is_recorded_and_sent():
    for word in ("MONITORED", "screenshot", "time", "computer name", "IP address",
                 "location", "emails"):
        assert word in banner.NOTICE


def test_tray_tooltips_fit_the_windows_limit():
    assert "monitored" in banner.TOOLTIP_ARMED
    assert max(len(banner.TOOLTIP_ARMED), len(banner.TOOLTIP_DISARMED)) <= 127
    assert tray.TOOLTIP_ARMED is banner.TOOLTIP_ARMED


def test_missing_display_is_logged_and_does_not_raise(tmp_path, monkeypatch, caplog):
    def no_display():
        raise RuntimeError("no display")

    monkeypatch.setitem(sys.modules, "tkinter", SimpleNamespace(Tk=no_display))

    make_banner(tmp_path)._run()

    assert "notice cannot be shown" in caplog.text


@pytest.mark.parametrize("started", [False, True])
def test_stop_is_safe(tmp_path, monkeypatch, started):
    notice = make_banner(tmp_path)
    monkeypatch.setattr(notice, "_show_after_activity", lambda: notice._stop.wait(5))
    if started:
        notice.start()
    notice.stop()
    assert not notice._thread.is_alive()


def test_tray_tooltip_says_the_state_is_unreadable(tmp_path):
    store = StateStore(tmp_path / "state.json")
    assert tray.tooltip_for(store) == banner.TOOLTIP_DISARMED
    store.arm()
    store.path.write_bytes(b"{")

    text = tray.tooltip_for(store)

    assert "ARMED" in text and "unreadable" in text and len(text) <= 127
