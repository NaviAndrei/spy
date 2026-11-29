import argparse
from pathlib import Path

import spy.__main__ as cli
import spy.tray
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.health import read_health
from spy.state import StateStore


def test_run_starts_disarmed_even_if_left_armed(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.record_alert(123.0)
    armed_at_tray_start = []
    cfg = Config(
        email=EmailConfig(sender="a@example.com", app_password="x", recipient="a@example.com"),
        detector=DetectorConfig(),
        alert=AlertConfig(),
        path=Path("config.toml"),
    )

    monkeypatch.setenv("APPDATA", str(tmp_path))  # keep health.json out of the real one
    monkeypatch.setattr(cli, "setup_logging", lambda: None)
    monkeypatch.setattr(cli, "set_level", lambda level: None)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    monkeypatch.setattr(cli, "_store", lambda: store)
    monkeypatch.setattr(cli, "get_default_detector", lambda: None)
    monkeypatch.setattr(cli, "run_forever", lambda *a: None)
    monkeypatch.setattr(
        spy.tray, "run_tray", lambda s: armed_at_tray_start.append(s.load().armed)
    )

    assert cli.cmd_run(argparse.Namespace()) == 0
    assert armed_at_tray_start == [False]
    assert store.load().last_alert_ts == 123.0
    assert read_health(tmp_path / "spy" / "health.json").heartbeat_ts == 0.0
