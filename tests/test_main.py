import argparse
import tempfile
from pathlib import Path

import pytest

import spy.__main__ as cli
import spy.tray
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.health import read_health
from spy.outbox import default_outbox_path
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
    watcher_args = []
    monkeypatch.setattr(cli, "run_forever", lambda *a: watcher_args.append(a))
    monkeypatch.setattr(
        spy.tray, "run_tray", lambda s: armed_at_tray_start.append(s.load().armed)
    )
    banner_calls = []

    class FakeBanner:
        def __init__(self, store):
            self.store = store

        def start(self):
            banner_calls.append(("start", self.store.load().armed))

        def stop(self):
            banner_calls.append(("stop", None))

    monkeypatch.setattr(cli, "Banner", FakeBanner)

    assert cli.cmd_run(argparse.Namespace()) == 0
    assert armed_at_tray_start == [False]
    assert banner_calls == [("start", False), ("stop", None)]
    assert store.load().last_alert_ts == 123.0
    assert read_health(tmp_path / "spy" / "health.json").heartbeat_ts == 0.0
    assert watcher_args[0][5].is_set()  # Quit told watcher and sender to stop


@pytest.fixture
def stored(tmp_path):
    """Queue files of every kind, plus a screenshot an old version left in temp."""
    queue = default_outbox_path()
    queue.mkdir(parents=True)
    names = ["a1.json", "a1.shot", "b2.bad", "c3.tmp", "d4.png"]
    paths = [queue / name for name in names]
    paths.append(Path(tempfile.gettempdir()) / "spy-alert-old.png")
    for path in paths:
        path.write_bytes(b"personal data")
    bystander = Path(tempfile.gettempdir()) / "someone-elses.png"
    bystander.write_bytes(b"keep")
    return paths, bystander


def test_erase_all_removes_everything_and_reports_it(stored, monkeypatch, capsys):
    paths, bystander = stored
    monkeypatch.setattr("builtins.input", lambda _prompt: "yes")

    assert cli.main(["erase", "--all"]) == 0

    assert [p for p in paths if p.exists()] == []
    assert bystander.read_bytes() == b"keep"
    out = capsys.readouterr().out
    assert "Erased 6 file(s)" in out
    for part in ("queued alerts: 1", "screenshots: 3", "set-aside entries: 1",
                 "temporary files: 1", "mailbox"):
        assert part in out


@pytest.mark.parametrize("answer", ["", "y", "no", EOFError])
def test_erase_needs_a_clear_yes(stored, monkeypatch, answer):
    paths, _ = stored

    def reply(_prompt):
        if answer is EOFError:
            raise EOFError
        return answer

    monkeypatch.setattr("builtins.input", reply)

    assert cli.main(["erase", "--all"]) == 1
    assert all(p.read_bytes() == b"personal data" for p in paths)


def test_erase_with_nothing_stored_does_not_ask(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _prompt: pytest.fail("asked"))
    assert cli.main(["erase", "--all"]) == 0
    assert "Nothing to erase" in capsys.readouterr().out


def test_erase_requires_all():
    with pytest.raises(SystemExit):
        cli.main(["erase"])


def test_erase_reports_a_file_it_cannot_delete(stored, monkeypatch, capsys):
    paths, _ = stored
    real_unlink = Path.unlink

    def locked(path, *args, **kwargs):
        if path.name == "a1.shot":
            raise PermissionError("in use")
        real_unlink(path, *args, **kwargs)

    monkeypatch.setattr("builtins.input", lambda _prompt: "yes")
    monkeypatch.setattr(Path, "unlink", locked)

    assert cli.main(["erase", "--all"]) == 1
    assert "a1.shot" in capsys.readouterr().err
    assert [p.name for p in paths if p.exists()] == ["a1.shot"]  # the rest went
