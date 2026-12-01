import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest

from spy import service
from spy.capture import AlertDetails
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.detector import FakeDetector
from spy.health import HealthReporter, read_health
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
        self.sent.append(screenshot)


@pytest.fixture
def mail(monkeypatch):
    mail = Mail()

    monkeypatch.setattr(service, "send_alert", mail)
    monkeypatch.setattr(service, "local_details", lambda: DETAILS)
    monkeypatch.setattr(service, "locate", lambda details: details)
    monkeypatch.setattr(service, "take_screenshot", lambda: b"png")
    return mail


@pytest.fixture
def store(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    return store


@pytest.fixture
def outbox(tmp_path):
    return Outbox(tmp_path / "pending")


class Agent:
    """Both threads' work, one after the other, so time stays under control."""

    def __init__(self, store, cfg, outbox, detector):
        self.watcher = service.Watcher(detector, store, cfg, outbox)
        self.sender = service.Sender(cfg, outbox)

    def step(self, now):
        self.watcher.step(now)
        self.sender.step(now)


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
    watcher = Agent(store, cfg, outbox, detector)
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
    restarted, _ = make_watcher(store, Outbox(outbox.directory), alert_delay=10)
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


def test_corrupt_entry_does_not_keep_its_screenshot(outbox):
    alert = outbox.add(DETAILS, b"png", now=1.0, not_before=1.0)
    (outbox.directory / f"{alert.alert_id}.json").write_text("{", encoding="utf-8")

    assert outbox.pending() == []
    assert [p.name for p in outbox.directory.iterdir()] == [f"{alert.alert_id}.bad"]


# Fails before and after the screenshot has reached the queue folder.
@pytest.mark.parametrize("failing", ["spy.outbox.os.replace", "spy.outbox.Outbox._write"])
def test_failed_store_leaves_no_screenshot(tmp_path, outbox, monkeypatch, failing):

    def disk_full(*_args):
        raise OSError("disk full")

    monkeypatch.setattr(failing, disk_full)
    with pytest.raises(OSError, match="disk full"):
        outbox.add(DETAILS, b"png", now=1.0, not_before=1.0)

    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_a_failing_step_does_not_stop_the_watcher(monkeypatch, caplog):
    calls = []

    def step(_self, _now):
        calls.append(1)
        if len(calls) < 3:
            raise OSError("disk full")
        raise KeyboardInterrupt  # ends the endless loop

    monkeypatch.setattr(service.Watcher, "step", step)
    monkeypatch.setattr(service.Sender, "step", lambda _self, _now: None)
    cfg = type("Cfg", (), {"detector": DetectorConfig(poll_interval_seconds=0.01)})()

    with pytest.raises(KeyboardInterrupt):
        service.run_forever(None, None, cfg, None)

    assert len(calls) == 3
    assert caplog.text.count("Watcher step failed") == 1


def test_a_failing_step_is_retried_until_stopped(caplog):
    calls, stop = [], threading.Event()

    def step(_now):
        calls.append(1)
        if len(calls) < 3:
            raise OSError("disk full")
        stop.set()

    service._repeat("Sender", step, 0.0, stop)

    assert len(calls) == 3
    assert caplog.text.count("Sender step failed") == 1


# FR-13: the screenshot first, and nothing slow on the detection loop.


class Stalled:
    """A network call that does not answer until the test lets it."""

    def __init__(self, answer=lambda *args: None):
        self.answer = answer
        self.entered = threading.Event()
        self.let_go = threading.Event()

    def __call__(self, *args):
        self.entered.set()
        self.let_go.wait(10)
        return self.answer(*args)


@contextmanager
def stalled_step(sender, now, call):
    """Run one sender step on its own thread, stopped inside `call`."""
    thread = threading.Thread(target=sender.step, args=(now,), daemon=True)
    thread.start()
    try:
        assert call.entered.wait(5), "the sender never made the call"
        yield
    finally:
        call.let_go.set()
        thread.join(5)
    assert not thread.is_alive()


def test_screenshot_is_stored_before_any_network_call(
    mail, store, outbox, monkeypatch
):
    monkeypatch.setattr(service, "locate", lambda _d: pytest.fail("looked up"))
    monkeypatch.setattr(service, "send_alert", lambda *a: pytest.fail("sent"))
    agent, detector = make_watcher(store, outbox)
    detector.bump(1001.0)

    agent.watcher.step(1002.0)

    [alert] = outbox.pending()
    assert outbox.screenshot(alert.alert_id) == b"png"


@pytest.mark.parametrize(
    "name, answer", [("locate", lambda details: details), ("send_alert", lambda *a: None)]
)
def test_new_screenshot_is_stored_while_the_network_hangs(
    mail, store, outbox, monkeypatch, name, answer
):
    call = Stalled(answer)
    monkeypatch.setattr(service, name, call)
    agent, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    agent.watcher.step(1002.0)

    with stalled_step(agent.sender, 1002.0, call):
        detector.bump(1070.0)  # past the cooldown
        agent.watcher.step(1071.0)
        assert len(outbox.pending()) == 2


def test_alert_is_not_sent_before_its_lookup_ends(mail, store, outbox, monkeypatch):
    lookup = Stalled(lambda details: details)
    monkeypatch.setattr(service, "locate", lookup)
    agent, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    agent.watcher.step(1002.0)

    with stalled_step(agent.sender, 1002.0, lookup):
        assert outbox.next_due(5000.0) is None
        assert mail.sent == []

    assert mail.sent == [b"png"]


def test_sender_leaves_an_alert_that_can_still_be_cancelled(mail, store, outbox):
    agent, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    agent.watcher.step(1002.0)

    agent.sender.step(1030.0)  # past the delay, before the watcher has looked
    assert mail.sent == []

    store.disarm()
    agent.step(1030.0)
    assert mail.sent == []
    assert list(outbox.directory.iterdir()) == []


def test_cancel_during_the_lookup_leaves_nothing(mail, store, outbox, monkeypatch):
    lookup = Stalled(lambda details: replace(details, public_ip="203.0.113.9"))
    monkeypatch.setattr(service, "locate", lookup)
    agent, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    agent.watcher.step(1002.0)

    with stalled_step(agent.sender, 1002.0, lookup):
        store.disarm()
        agent.watcher.step(1003.0)

    assert mail.sent == []
    assert list(outbox.directory.iterdir()) == []


def test_location_is_stored_encrypted_and_sent(mail, store, outbox, monkeypatch):
    sent = []
    monkeypatch.setattr(
        service, "locate", lambda d: replace(d, public_ip="203.0.113.9")
    )
    monkeypatch.setattr(service, "send_alert", lambda _c, d, _s: sent.append(d))
    agent, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    agent.step(1002.0)

    stored = b"".join(p.read_bytes() for p in outbox.directory.iterdir())
    assert b"203.0.113.9" not in stored
    [alert] = outbox.pending()
    assert outbox.details(alert).public_ip == "203.0.113.9"

    agent.step(1012.0)
    assert [d.public_ip for d in sent] == ["203.0.113.9"]


def test_restart_before_the_lookup_sends_without_it(
    mail, store, outbox, monkeypatch
):
    monkeypatch.setattr(service, "locate", lambda _d: pytest.fail("looked up"))
    agent, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    agent.watcher.step(1002.0)

    restarted = Outbox(outbox.directory)
    service.Sender(agent.sender.cfg, restarted).step(1020.0)

    assert mail.sent == [b"png"]


def test_a_lookup_that_raises_does_not_hold_the_alert_back(
    mail, store, outbox, monkeypatch
):
    def broken(_details):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(service, "locate", broken)
    agent, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    agent.watcher.step(1002.0)

    with pytest.raises(RuntimeError):
        agent.sender.step(1002.0)
    agent.sender.step(1003.0)

    assert mail.sent == [b"png"]


def test_sender_starts_nothing_once_stopped(mail, outbox, monkeypatch):
    monkeypatch.setattr(service, "locate", lambda _d: pytest.fail("looked up"))
    outbox.add(DETAILS, b"png", now=1.0, not_before=1.0, needs_location=True)
    outbox.add(DETAILS, b"png", now=1.0, not_before=1.0)
    stop = threading.Event()
    stop.set()

    service.Sender(None, outbox, stop=stop).step(1000.0)

    assert mail.sent == []


def test_stop_does_not_wait_for_a_stalled_send(mail, store, outbox, monkeypatch):
    send = Stalled()
    monkeypatch.setattr(service, "send_alert", send)
    store.disarm()
    now = time.time()  # the real threads use the real clock
    outbox.add(DETAILS, b"png", now=now, not_before=now)
    cfg = type("Cfg", (), {"email": None, "detector": DetectorConfig(0.01)})()
    stop = threading.Event()
    watcher = threading.Thread(
        target=service.run_forever,
        args=(FakeDetector(0.0), store, cfg, outbox, None, stop),
        daemon=True,
    )
    watcher.start()
    try:
        assert send.entered.wait(5)
        [sender] = [t for t in threading.enumerate() if t.name == "sender"]
        stop.set()
        watcher.join(2)
        assert not watcher.is_alive()
        assert sender.daemon and sender.is_alive()  # stuck, and holding up nothing
        assert len(outbox.pending()) == 1  # still queued for the next start
    finally:
        send.let_go.set()
    sender.join(5)
    assert not sender.is_alive()


# FR-12: safe state changes.


def test_disarm_during_capture_is_not_sent(mail, store, outbox, monkeypatch):
    def screenshot_while_disarming():
        store.disarm()
        return b"png"

    monkeypatch.setattr(service, "take_screenshot", screenshot_while_disarming)
    watcher, detector = make_watcher(store, outbox)  # no alert delay
    detector.bump(1001.0)
    run(watcher, 1002, 1010)

    assert mail.sent == []
    assert list(outbox.directory.iterdir()) == []
    assert store.load().armed is False


def test_quick_disarm_and_rearm_cancels_the_held_alert(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    watcher.step(1002.0)
    store.disarm()
    store.arm()  # the watcher never saw "disarmed"
    run(watcher, 1003, 1030)

    assert mail.sent == []
    assert list(outbox.directory.iterdir()) == []


def test_a_bad_file_keeps_watching_and_is_not_overwritten(mail, store, outbox):
    watcher, detector = make_watcher(store, outbox, alert_delay=10)
    detector.bump(1001.0)
    watcher.step(1002.0)
    store.path.write_bytes(b"{")  # damaged while an alert is held
    run(watcher, 1003, 1020)

    assert mail.sent == [b"png"]
    assert store.path.read_bytes() == b"{"
    detector.bump(1030.0)
    run(watcher, 1031, 1050)  # cooldown is remembered without the file
    assert len(mail.sent) == 1


def test_a_failed_record_does_not_alert_twice(mail, store, outbox, monkeypatch):
    watcher, detector = make_watcher(store, outbox)

    def refuse(_state):
        raise PermissionError("read only")

    monkeypatch.setattr(store, "_write", refuse)
    detector.bump(1001.0)
    run(watcher, 1002, 1100)

    assert mail.sent == [b"png"]


def test_a_future_alert_time_does_not_silence_alerts(mail, store, outbox):
    store.record_alert(5_000_000.0)  # the clock was set back since
    watcher, detector = make_watcher(store, outbox)
    detector.bump(1001.0)
    run(watcher, 1002, 1010)

    assert mail.sent == [b"png"]


def test_health_reports_what_the_watcher_holds(store, outbox, tmp_path, monkeypatch):
    reporter = HealthReporter(tmp_path / "health.json")
    stop = threading.Event()
    steps = []

    def step(self, _now):
        steps.append(1)
        self.store.load()
        self._armed_since = 1.0
        if len(steps) == 2:
            stop.set()

    monkeypatch.setattr(service.Watcher, "step", step)
    monkeypatch.setattr(service.Sender, "step", lambda _self, _now: None)
    store.path.write_bytes(b"{")
    cfg = type("Cfg", (), {"detector": DetectorConfig(0.01)})()

    service.run_forever(None, store, cfg, outbox, reporter, stop)

    health = read_health(reporter.path)
    assert health.armed is True
    assert health.state_problem
