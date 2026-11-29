import argparse

import spy.__main__ as cli
import spy.tray
from spy.state import StateStore


def test_run_starts_disarmed_even_if_left_armed(tmp_path, monkeypatch):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.record_alert(123.0)
    armed_at_tray_start = []

    monkeypatch.setattr(cli, "load_config", lambda: None)
    monkeypatch.setattr(cli, "_store", lambda: store)
    monkeypatch.setattr(cli, "get_default_detector", lambda: None)
    monkeypatch.setattr(cli, "run_forever", lambda *a: None)
    monkeypatch.setattr(
        spy.tray, "run_tray", lambda s: armed_at_tray_start.append(s.load().armed)
    )

    assert cli.cmd_run(argparse.Namespace()) == 0
    assert armed_at_tray_start == [False]
    assert store.load().last_alert_ts == 123.0
