from pathlib import Path

from spy.state import State, StateStore
from spy.config import Config, EmailConfig, DetectorConfig, AlertConfig
from spy.detector import FakeDetector
from spy.service import check_once


def make_cfg(cooldown=60.0) -> Config:
    return Config(
        email=EmailConfig(sender="a@gmail.com", app_password="x", recipient="a@gmail.com"),
        detector=DetectorConfig(poll_interval_seconds=0.1),
        alert=AlertConfig(cooldown_seconds=cooldown),
        path=Path("/dev/null"),
    )


def test_state_defaults_disarmed(tmp_path):
    store = StateStore(tmp_path / "state.json")
    state = store.load()
    assert state.armed is False
    assert state.last_alert_ts == 0.0


def test_arm_and_disarm_roundtrip(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    assert store.load().armed is True
    store.disarm()
    assert store.load().armed is False


def test_cooldown_boundary():
    state = State(armed=True, last_alert_ts=100.0)
    assert state.in_cooldown(now=159.9, cooldown_seconds=60) is True
    assert state.in_cooldown(now=160.0, cooldown_seconds=60) is False
    assert state.in_cooldown(now=200.0, cooldown_seconds=60) is False


def test_never_alerted_not_in_cooldown():
    state = State(armed=True, last_alert_ts=0.0)
    assert state.in_cooldown(now=1000.0, cooldown_seconds=60) is False


def test_check_once_no_alert_when_disarmed(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.json")
    store.disarm()
    detector = FakeDetector(initial_ts=1000.0)
    cfg = make_cfg()

    fired = check_once(detector, store, cfg, armed_since=0.0, now=1001.0)
    assert fired is False


def test_check_once_no_alert_for_stale_activity(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    detector = FakeDetector(initial_ts=50.0)  # activity happened before arming
    cfg = make_cfg()

    fired = check_once(detector, store, cfg, armed_since=100.0, now=200.0)
    assert fired is False


def test_check_once_alerts_on_new_activity(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    detector = FakeDetector(initial_ts=150.0)  # activity after arming
    cfg = make_cfg()

    sent = {}

    def fake_fire(cfg_arg, now_arg):
        sent["fired"] = True

    monkeypatch.setattr("spy.service._fire_alert", fake_fire)

    fired = check_once(detector, store, cfg, armed_since=100.0, now=151.0)
    assert fired is True
    assert sent.get("fired") is True
    assert store.load().last_alert_ts == 151.0


def test_check_once_respects_cooldown(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.record_alert(when=100.0)
    detector = FakeDetector(initial_ts=110.0)
    cfg = make_cfg(cooldown=60.0)

    monkeypatch.setattr("spy.service._fire_alert", lambda *a, **k: None)

    # 30s after last alert, still within 60s cooldown -> suppressed
    fired = check_once(detector, store, cfg, armed_since=0.0, now=130.0)
    assert fired is False

    # 61s after last alert -> allowed again
    fired = check_once(detector, store, cfg, armed_since=0.0, now=161.0)
    assert fired is True
