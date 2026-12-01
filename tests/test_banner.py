"""The monitoring notice, with a stand-in for Tk so no window opens."""
import sys
from types import SimpleNamespace

import pytest

from spy import banner, tray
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


def test_notice_follows_the_armed_state(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.json")
    notice = banner.Banner(store)
    root = FakeRoot([store.arm, lambda: None, store.disarm, notice._stop.set])
    labels = []

    def label(_root, **options):
        labels.append(options["text"])
        return SimpleNamespace(pack=lambda: None)

    monkeypatch.setitem(sys.modules, "tkinter", SimpleNamespace(Tk=lambda: root, Label=label))
    notice._run()

    # Hidden while disarmed, shown while armed, hidden again after disarm.
    assert root.history == [False, True, True, False]
    assert labels == [banner.NOTICE]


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

    banner.Banner(StateStore(tmp_path / "state.json"))._run()

    assert "notice cannot be shown" in caplog.text


@pytest.mark.parametrize("started", [False, True])
def test_stop_is_safe(tmp_path, monkeypatch, started):
    notice = banner.Banner(StateStore(tmp_path / "state.json"))
    monkeypatch.setattr(notice, "_show_while_armed", lambda: notice._stop.wait(5))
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
