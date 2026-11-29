from pathlib import Path

import pytest

from spy import service
from spy.capture import AlertDetails
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.detector import FakeDetector
from spy.outbox import MAX_PENDING, Outbox
from spy.state import StateStore

DETAILS = AlertDetails("2026-11-29 12:00:00", "HOST", "1.2.3.4", "Cluj, RO")
ARMED_AT = 1000.0


class Mail:
    """Stands in for SMTP. Records send times; fails while `online` is False."""

    def __init__(self):
        self.online = True
        self.sent: list[bytes] = []

    def __call__(self, _cfg, _details, screenshot):
        if not self.online:
            raise OSError("offline")
        self.sent.append(screenshot.read_bytes())


@pytest.fixture
def mail(monkeypatch):
    mail = Mail()

    def fake_screenshot(path):
        path.write_bytes(b"png")
        return path

    monkeypatch.setattr(service, "send_alert", mail)
    monkeypatch.setattr(service, "gather_details", lambda: DETAILS)
    monkeypatch.setattr(service, "take_screenshot", fake_screenshot)
    return mail


@pytest.fixture
def store(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    return store


@pytest.fixture
def outbox(tmp_path):
    return Outbox(tmp_path / "pending")


def make_watcher(store, outbox, arm_delay=0.0, alert_delay=0.0):
    cfg = Config(
        email=EmailConfig(sender="a@example.com", app_password="x", recipient="a@example.com"),
        detector=DetectorConfig(),
        alert=AlertConfig(
            cooldown_seconds=60.0,
            arm_delay_seconds=arm_delay,
            alert_delay_seconds=alert_delay,
        ),
        path=Path("config.toml"),
    )
    detector = FakeDetector(0.0)
    watcher = service.Watcher(detector, store, cfg, outbox)
    watcher.step(ARMED_AT)
    return watcher, detector


def run(watcher, first, last):
    for now in range(int(first), int(last) + 1):
        watcher.step(float(now))


def test_no_alert_for_activity_before_arming(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox)
    detector.bump(ARMED_AT - 5)
    run(watcher, 1001, 1010)
    assert mail.sent == []


def test_no_alert_when_disarmed(mail, store, outbox):
    store.disarm()
    watcher, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    run(watcher, 1002, 1010)
    assert mail.sent == []


def test_single_input_alerts_only_once(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    run(watcher, 1002, 1302)
    assert mail.sent == [b"png"]
    assert store.load().last_alert_ts == 1002.0
    assert outbox.pending() == []


def test_new_input_respects_cooldown(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    run(watcher, 1002, 1030)
    detector.bump(1030.0)
    run(watcher, 1031, 1061)
    assert len(mail.sent) == 1
    watcher.step(1062.0)
    assert len(mail.sent) == 2


def test_input_during_arm_delay_is_ignored(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox, arm_delay=10)
    detector.bump(1009.0)
    run(watcher, 1009, 1030)
    assert mail.sent == []
    detector.bump(1031.0)
    watcher.step(1032.0)
    assert len(mail.sent) == 1


def test_alert_waits_for_the_delay(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    run(watcher, 1002, 1011)
    assert mail.sent == []
    watcher.step(1012.0)
    assert len(mail.sent) == 1


def test_disarm_during_delay_cancels_and_deletes(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    watcher.step(1002.0)
    store.disarm()
    run(watcher, 1003, 1030)
    assert mail.sent == []
    assert list(outbox.directory.iterdir()) == []
    assert store.load().last_alert_ts == 0.0


def test_held_alert_survives_a_restart(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    watcher.step(1002.0)

    store.disarm()  # what `run` does at startup, before the new watcher exists
    restarted, _ = make_watcher(store, outbox, alert_delay=10)
    restarted.step(1020.0)
    assert mail.sent == [b"png"]


def test_failed_send_is_retried_with_backoff_even_after_disarm(mail, store, outbox):
    mail.online = False
    watcher, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    watcher.step(1002.0)
    [alert] = outbox.pending()
    assert (alert.attempts, alert.next_attempt_ts) == (1, 1032.0)

    watcher.step(1032.0)
    assert outbox.pending()[0].next_attempt_ts == 1092.0

    store.disarm()
    mail.online = True
    watcher.step(1091.0)
    assert mail.sent == []
    watcher.step(1092.0)
    assert mail.sent == [b"png"]
    assert list(outbox.directory.iterdir()) == []


def test_outbox_is_capped_and_skips_corrupt_entries(outbox):
    for i in range(MAX_PENDING + 3):
        outbox.add(DETAILS, None, now=float(i), not_before=float(i))
    assert [a.created_ts for a in outbox.pending()] == [float(i) for i in range(3, 23)]

    (outbox.directory / "broken.json").write_text("{", encoding="utf-8")
    assert len(outbox.pending()) == MAX_PENDING
    assert (outbox.directory / "broken.bad").is_file()


def test_corrupt_entry_does_not_keep_its_screenshot(tmp_path, outbox):
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"png")
    alert = outbox.add(DETAILS, shot, now=1.0, not_before=1.0)
    (outbox.directory / f"{alert.alert_id}.json").write_text("{", encoding="utf-8")

    assert outbox.pending() == []
    assert [p.name for p in outbox.directory.iterdir()] == [f"{alert.alert_id}.bad"]


# Fails before and after the screenshot has reached the queue folder.
@pytest.mark.parametrize("failing", ["spy.outbox.shutil.move", "spy.outbox.os.replace"])
def test_failed_store_leaves_no_screenshot(tmp_path, outbox, monkeypatch, failing):
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"png")

    def disk_full(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(failing, disk_full)
    with pytest.raises(OSError, match="disk full"):
        outbox.add(DETAILS, shot, now=1.0, not_before=1.0)

    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_a_failing_step_does_not_stop_the_watcher(monkeypatch, caplog):
    calls = []

    def step(_self, _now):
        calls.append(1)
        if len(calls) < 3:
            raise OSError("disk full")
        raise KeyboardInterrupt  # ends the endless loop

    monkeypatch.setattr(service.Watcher, "step", step)
    monkeypatch.setattr(service.time, "sleep", lambda _s: None)
    cfg = type("Cfg", (), {"detector": DetectorConfig()})()

    with pytest.raises(KeyboardInterrupt):
        service.run_forever(None, None, cfg, None)

    assert len(calls) == 3
    assert caplog.text.count("Watcher step failed") == 1
