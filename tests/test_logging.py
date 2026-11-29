import json
import logging
import sys
import threading

import pytest

from spy import service
from spy.capture import AlertDetails
from spy.config import ConfigError, load_config
from spy.health import STALE_AFTER_SECONDS, HealthReporter, read_health
from spy.logging_setup import setup_logging
from spy.outbox import Outbox
from spy.state import StateStore


@pytest.fixture
def log_file(tmp_path, monkeypatch):
    """Real logging setup against a temp file, with global state restored."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    spy_level = logging.getLogger("spy").level
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    monkeypatch.setattr(logging, "raiseExceptions", logging.raiseExceptions)
    root.handlers = []

    path = tmp_path / "logs" / "spy.log"
    setup_logging(path)
    yield path

    for handler in root.handlers:
        handler.close()
    root.handlers, root.level = handlers, level
    logging.getLogger("spy").setLevel(spy_level)


def entries(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_json_lines_with_extra_fields_and_redaction(log_file):
    logging.getLogger("spy.test").info(
        "to %s", "someone@example.com", extra={"alert_id": "abc"}
    )
    [entry] = entries(log_file)
    assert entry["msg"] == "to <email>"
    assert entry["alert_id"] == "abc"
    assert entry["level"] == "INFO"
    assert entry["run_id"]


def test_non_string_fields_are_redacted(log_file):
    logging.getLogger("spy.test").info(
        "x",
        extra={
            "to": ["someone@example.com"],
            "error": ValueError("someone@example.com"),
            "by_address": {"someone@example.com": 2},
        },
    )
    [entry] = entries(log_file)
    assert "someone@example.com" not in log_file.read_text(encoding="utf-8")
    assert entry["to"] == ["<email>"]
    assert entry["error"] == "<email>"
    assert entry["by_address"] == {"<email>": 2}


def test_logging_the_config_does_not_reveal_the_password(log_file, tmp_path):
    marker = "dummy-" + "credential-value"
    path = tmp_path / "config.toml"
    path.write_text(
        f'[email]\nsender = "a@example.com"\napp_password = "{marker}"\n', encoding="utf-8"
    )
    cfg = load_config(path)

    logging.getLogger("spy.test").info("config %s", cfg, extra={"email": cfg.email})

    assert cfg.email.app_password == marker
    assert marker not in repr(cfg)
    assert marker not in log_file.read_text(encoding="utf-8")


def test_thread_crash_is_logged(log_file):
    def boom():
        raise RuntimeError("watcher died")

    thread = threading.Thread(target=boom, name="watcher")
    thread.start()
    thread.join()

    [entry] = entries(log_file)
    assert entry["level"] == "CRITICAL"
    assert "watcher died" in entry["exception"]


def test_failed_send_is_logged_without_leaking_addresses(log_file, tmp_path, monkeypatch):
    def refuse(*_args):
        raise OSError("refused someone@example.com")

    monkeypatch.setattr(service, "send_alert", refuse)
    outbox = Outbox(tmp_path / "pending")
    alert = outbox.add(AlertDetails("t", "h", "ip", "loc"), None, now=1.0, not_before=1.0)
    cfg = type("Cfg", (), {"email": None})()
    store = StateStore(tmp_path / "state.json")

    service.Watcher(None, store, cfg, outbox).step(1000.0)

    [failure] = entries(log_file)
    assert failure["level"] == "ERROR"
    assert failure["alert_id"] == alert.alert_id
    assert "someone@example.com" not in log_file.read_text(encoding="utf-8")


def test_unwritable_log_location_does_not_raise(log_file, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("")
    setup_logging(blocker / "spy.log")


def test_heartbeat_roundtrip_and_stop(tmp_path):
    reporter = HealthReporter(tmp_path / "health.json")
    reporter.beat(now=1000.0)
    reporter.record_send(False)

    health = read_health(reporter.path)
    assert health.is_alive(1001.0)
    assert not health.is_alive(1000.0 + STALE_AFTER_SECONDS)
    assert health.last_send_ok is False

    reporter.stop()
    assert not read_health(reporter.path).is_alive(1001.0)


def test_missing_health_file(tmp_path):
    assert read_health(tmp_path / "nope.json") is None


@pytest.mark.parametrize("level, expected", [("debug", "DEBUG"), ("loud", None)])
def test_log_level_config(tmp_path, level, expected):
    path = tmp_path / "config.toml"
    path.write_text(
        '[email]\nsender = "a@example.com"\napp_password = "x"\n'
        f'[logging]\nlevel = "{level}"\n',
        encoding="utf-8",
    )
    if expected is None:
        with pytest.raises(ConfigError):
            load_config(path)
    else:
        assert load_config(path).logging.level == expected
