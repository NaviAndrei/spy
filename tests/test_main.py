import argparse
import contextlib
import json
import sqlite3
import tempfile
import time
from dataclasses import replace
from pathlib import Path

import pytest

import spy.__main__ as cli
import spy.tray
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.health import default_health_path, read_health
from spy.logging_setup import default_log_path
from spy.outbox import default_outbox_path
from spy.state import StateStore, default_state_path
from spy.store import Store, default_database_path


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
        def __init__(self, store, detector, arm_delay_seconds):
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


# FR-12: what the commands say about an unreadable state file.


def damaged_state(content=b"{"):
    path = default_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def running_watcher(**fields):
    default_health_path().parent.mkdir(parents=True, exist_ok=True)
    data = {"pid": 1, "heartbeat_ts": time.time(), "last_send_ok": None, **fields}
    default_health_path().write_text(json.dumps(data), encoding="utf-8")


def test_status_reports_unknown(capsys):
    damaged_state()
    running_watcher(armed=True, state_problem="ValueError: damaged")

    assert cli.main(["status"]) == 0

    out = capsys.readouterr().out
    assert "armed: UNKNOWN (state file unreadable:" in out
    assert "armed: False" not in out
    assert "watcher holds: armed" in out
    assert "watcher state problem: ValueError: damaged" in out


def test_status_copes_with_health_from_an_older_version(capsys):
    damaged_state()
    running_watcher()  # no "armed" or "state_problem" keys

    assert cli.main(["status"]) == 0

    out = capsys.readouterr().out
    assert "watcher: running (pid 1)" in out
    assert "watcher holds: unknown" in out


@pytest.mark.parametrize("fields", [{}, {"armed": False, "state_problem": None}])
def test_status_with_a_readable_state_adds_no_lines(fields, capsys):
    running_watcher(**fields)
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "armed: False" in out
    assert "watcher: running (pid 1)" in out
    assert "watcher holds" not in out


def test_disarm_repairs_a_bad_file_and_says_so(capsys):
    path = damaged_state()
    default_log_path().parent.mkdir(parents=True, exist_ok=True)

    assert cli.main(["disarm"]) == 0

    out = capsys.readouterr().out
    assert "was unreadable" in out and "state.json.bad" in out
    assert path.with_name("state.json.bad").read_bytes() == b"{"
    assert "unreadable" in default_log_path().read_text(encoding="utf-8")


@pytest.mark.parametrize("command", ["arm", "disarm"])
def test_a_change_that_cannot_be_written_fails_loudly(command, monkeypatch, capsys):
    def refuse(self, _state):
        raise PermissionError("read only")

    monkeypatch.setattr(StateStore, "_write", refuse)

    assert cli.main([command]) == 1

    captured = capsys.readouterr()
    assert f"Could not {command}" in captured.err
    assert captured.out == ""


def test_run_with_a_bad_file_starts_disarmed_and_says_why(monkeypatch, caplog):
    path = damaged_state()
    cfg = Config(
        email=EmailConfig(sender="a@example.com", app_password="x", recipient="a@example.com"),
        detector=DetectorConfig(),
        alert=AlertConfig(),
        path=Path("config.toml"),
    )
    armed = []
    monkeypatch.setattr(cli, "setup_logging", lambda: None)
    monkeypatch.setattr(cli, "set_level", lambda level: None)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    monkeypatch.setattr(cli, "get_default_detector", lambda: None)
    monkeypatch.setattr(cli, "run_forever", lambda *a: None)
    monkeypatch.setattr(spy.tray, "run_tray", lambda s: armed.append(s.load().armed))
    monkeypatch.setattr(
        cli, "Banner",
        lambda *_: argparse.Namespace(start=lambda: None, stop=lambda: None),
    )

    assert cli.cmd_run(argparse.Namespace()) == 0

    assert armed == [False]
    assert path.with_name("state.json.bad").read_bytes() == b"{"
    assert "unreadable" in caplog.text


# The preview engine flag (ADR-016)


def test_run_uses_v1_unless_v2_is_asked_for():
    parser = cli.build_parser()
    assert parser.parse_args(["run"]).engine == "v1"
    assert parser.parse_args(["run", "--engine", "v2"]).engine == "v2"


@pytest.fixture
def started(monkeypatch):
    """`run` with everything that would start replaced by a record of it."""
    cfg = Config(
        email=EmailConfig(
            sender="a@example.com", app_password="x", recipient="a@example.com"
        ),
        detector=DetectorConfig(),
        alert=AlertConfig(),
        path=Path("config.toml"),
    )
    calls = {}
    monkeypatch.setattr(cli, "setup_logging", lambda: None)
    monkeypatch.setattr(cli, "set_level", lambda level: None)
    monkeypatch.setattr(cli, "load_config", lambda: cfg)
    monkeypatch.setattr(cli, "get_default_detector", lambda: None)
    for name in ("run_forever", "run_engine", "start_sender", "start_delivery"):
        monkeypatch.setattr(
            cli, name, lambda *a, name=name: calls.__setitem__(name, a)
        )
    monkeypatch.setattr(spy.tray, "run_tray", lambda s: None)
    monkeypatch.setattr(
        cli,
        "Banner",
        lambda *a: argparse.Namespace(start=lambda: None, stop=lambda: None),
    )
    return calls


def test_without_the_flag_the_v1_watcher_runs_and_no_v2_database_appears(started):
    assert cli.main(["run"]) == 0

    assert set(started) == {"run_forever"}
    assert not default_database_path().exists()


def test_the_flag_runs_v2_and_keeps_sending_what_v1_queued(started):
    assert cli.main(["run", "--engine", "v2"]) == 0

    assert set(started) == {"run_engine", "start_sender", "start_delivery"}
    assert started["run_engine"][3].db_path == default_database_path()
    assert default_database_path().exists()


def test_v2_refuses_a_database_from_a_newer_spy(started, capsys):
    path = default_database_path()
    path.parent.mkdir(parents=True)
    with contextlib.closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO meta VALUES ('schema_version', '99')")

    assert cli.main(["run", "--engine", "v2"]) == 1

    assert started == {}
    assert "newer spy" in capsys.readouterr().err


def test_status_shows_what_v2_still_has_to_send(capsys):
    path = default_database_path()
    cli.main(["status"])
    assert "v2 " not in capsys.readouterr().out
    assert not path.exists()  # status creates nothing

    path.parent.mkdir(parents=True, exist_ok=True)
    with Store(path) as db:
        row = db.create_delivery(None)
        db.update_delivery(
            replace(row, attempts=1, last_error="SMTPAuthenticationError")
        )
    cli.main(["status"])

    out = capsys.readouterr().out
    assert "v2 incidents waiting to send: 1" in out
    assert "set-password" in out
