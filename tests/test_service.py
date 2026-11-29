from pathlib import Path

import pytest

from spy import service
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.detector import FakeDetector
from spy.state import StateStore

ARMED_SINCE = 1000.0


@pytest.fixture
def alerts(monkeypatch):
    fired: list[float] = []
    monkeypatch.setattr(service, "_fire_alert", lambda cfg, now: fired.append(now))
    return fired


@pytest.fixture
def store(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    return store


@pytest.fixture
def cfg():
    return Config(
        email=EmailConfig(sender="a@example.com", app_password="x", recipient="a@example.com"),
        detector=DetectorConfig(),
        alert=AlertConfig(cooldown_seconds=60.0),
        path=Path("config.toml"),
    )


def check(detector, store, cfg, now):
    return service.check_once(detector, store, cfg, ARMED_SINCE, now=now)


def test_no_alert_without_activity_since_arming(alerts, store, cfg):
    assert not check(FakeDetector(ARMED_SINCE), store, cfg, now=1010.0)
    assert alerts == []


def test_single_input_alerts_only_once(alerts, store, cfg):
    detector = FakeDetector(1001.0)
    for now in range(1002, 1303):
        check(detector, store, cfg, now=float(now))
    assert alerts == [1002.0]


def test_new_input_after_cooldown_alerts_again(alerts, store, cfg):
    detector = FakeDetector(1001.0)
    check(detector, store, cfg, now=1002.0)
    detector.bump(1100.0)
    assert check(detector, store, cfg, now=1101.0)
    assert alerts == [1002.0, 1101.0]


def test_input_during_cooldown_alerts_when_cooldown_ends(alerts, store, cfg):
    detector = FakeDetector(1001.0)
    check(detector, store, cfg, now=1002.0)
    detector.bump(1030.0)
    assert not check(detector, store, cfg, now=1031.0)
    assert check(detector, store, cfg, now=1062.0)
    assert alerts == [1002.0, 1062.0]
