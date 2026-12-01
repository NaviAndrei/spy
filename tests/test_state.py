import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from spy import state as state_module
from spy.instance import file_lock
from spy.state import State, StateStore, default_state_path

REPO = Path(__file__).resolve().parents[1]

# One per way the file can be damaged.
BAD_CONTENT = {
    "truncated": b"{",
    "empty": b"",
    "zeroes": b"\0" * 20,
    "not utf-8": b"\xff\xfe\x00",
    "a list": b"[]",
    "null": b"null",
    "no keys": b"{}",
    "armed is text": b'{"armed": "false", "last_alert_ts": 0}',
    "time is null": b'{"armed": true, "last_alert_ts": null}',
    "time is text": b'{"armed": true, "last_alert_ts": "x"}',
    "time is infinite": b'{"armed": true, "last_alert_ts": Infinity}',
    "time is negative": b'{"armed": true, "last_alert_ts": -1}',
    "time is huge": b'{"armed": true, "last_alert_ts": 1' + b"0" * 400 + b"}",
    "count is text": b'{"armed": true, "last_alert_ts": 0, "disarms": "1"}',
}


def child(code):
    """A second process, using the isolated data folder from conftest."""
    # Packages installed per user are found through APPDATA, which is redirected.
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    return subprocess.Popen(
        [sys.executable, "-c", code], cwd=REPO, env=env,
        stdout=subprocess.PIPE, text=True,
    )


def test_state_defaults_disarmed(tmp_path):
    store = StateStore(tmp_path / "state.json")
    state = store.load()
    assert state.armed is False
    assert state.last_alert_ts == 0.0
    assert store.problem is None  # a first run is not a problem


def test_arm_and_disarm_roundtrip(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    assert store.load().armed is True
    store.disarm()
    assert store.load().armed is False


def test_state_file_from_an_older_version_is_read(tmp_path):
    path = tmp_path / "state.json"
    path.write_text('{"armed": true, "last_alert_ts": 5.0}', encoding="utf-8")
    assert StateStore(path).load() == State(armed=True, last_alert_ts=5.0, disarms=0)


def test_cooldown_boundary():
    state = State(armed=True, last_alert_ts=100.0)
    assert state.in_cooldown(now=159.9, cooldown_seconds=60) is True
    assert state.in_cooldown(now=160.0, cooldown_seconds=60) is False
    assert state.in_cooldown(now=200.0, cooldown_seconds=60) is False


def test_never_alerted_not_in_cooldown():
    state = State(armed=True, last_alert_ts=0.0)
    assert state.in_cooldown(now=1000.0, cooldown_seconds=60) is False


def test_a_future_alert_time_is_ignored():
    state = State(armed=True, last_alert_ts=10_000.0)
    assert state.in_cooldown(now=100.0, cooldown_seconds=60) is False


# FR-12: a disarm is never overwritten.


def test_record_alert_never_changes_armed(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.disarm()
    store.record_alert(100.0)
    assert store.load() == State(armed=False, last_alert_ts=100.0, disarms=1)


def test_disarm_waits_for_a_record_in_progress(monkeypatch):
    store = StateStore(default_state_path())
    store.arm()
    real_write = store._write
    seen = []

    def write_while_another_process_disarms(state):
        other = child(
            "from spy.__main__ import main; print('ready', flush=True); "
            "raise SystemExit(main(['disarm']))"
        )
        assert other.stdout.readline().strip() == "ready"
        time.sleep(0.5)
        seen.append((other, other.poll()))  # still waiting for the lock
        real_write(state)

    monkeypatch.setattr(store, "_write", write_while_another_process_disarms)
    store.record_alert(100.0)

    [(other, early_exit)] = seen
    other.communicate(timeout=30)
    assert early_exit is None
    assert other.returncode == 0
    assert store.load() == State(armed=False, last_alert_ts=100.0, disarms=1)


def test_concurrent_processes_keep_the_disarm():
    store = StateStore(default_state_path())
    store.arm()
    writer = child(
        "from spy.state import StateStore, default_state_path\n"
        "store = StateStore(default_state_path())\n"
        "for n in range(150):\n"
        "    store.record_alert(float(n + 1))\n"
        "    if n == 20: print('going', flush=True)\n"
    )
    assert writer.stdout.readline().strip() == "going"
    reads = [store.load().armed for _ in range(20)]
    store.disarm()
    writer.communicate(timeout=60)

    assert writer.returncode == 0  # no write failed
    assert all(reads)  # never "disarmed" before the disarm
    assert store.load().armed is False
    assert store.load().last_alert_ts == 150.0
    assert store.problem is None


def test_reading_while_writing_never_fails_or_reports_disarmed(tmp_path):
    path = tmp_path / "state.json"
    StateStore(path).arm()
    stop = threading.Event()
    wrong = []

    def read():
        reader = StateStore(path)
        while not stop.is_set():
            if not reader.load().armed or reader.problem:
                wrong.append(reader.problem)
            time.sleep(0.001)

    readers = [threading.Thread(target=read) for _ in range(2)]
    for thread in readers:
        thread.start()
    try:
        writer = StateStore(path)
        for n in range(100):
            writer.record_alert(float(n + 1))
    finally:
        stop.set()
        for thread in readers:
            thread.join()
    assert wrong == []


def test_replace_is_retried_while_the_file_is_briefly_open(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    stream = store.path.open("rb")  # as an antivirus scan would
    closer = threading.Timer(0.2, stream.close)
    closer.start()
    try:
        store.disarm()
    finally:
        closer.join()
    assert store.load().armed is False


def test_disarm_fails_loudly_when_the_lock_is_held(tmp_path, monkeypatch):
    monkeypatch.setattr(state_module, "LOCK_TIMEOUT_SECONDS", 0.1)
    store = StateStore(tmp_path / "state.json")
    store.arm()
    with file_lock(tmp_path / "state.lock", 1.0), pytest.raises(TimeoutError):
        store.disarm()
    assert store.load().armed is True


# FR-12: an unreadable file does not disarm.


@pytest.mark.parametrize("content", BAD_CONTENT.values(), ids=BAD_CONTENT.keys())
def test_bad_content_keeps_the_last_state(tmp_path, content):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.path.write_bytes(content)

    assert store.load().armed is True
    assert store.problem


@pytest.mark.parametrize("damage", ["deleted", "folder"])
def test_a_file_that_disappears_keeps_the_last_state(tmp_path, damage):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.path.unlink()
    if damage == "folder":
        store.path.mkdir()

    assert store.load().armed is True
    assert store.problem


def test_tamper_is_logged_once_per_problem(tmp_path, caplog):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    store.path.write_bytes(b"{")
    for _ in range(5):
        store.load()

    [record] = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert record.event == "tamper"


@pytest.mark.parametrize("command, armed", [("arm", True), ("disarm", False)])
def test_arm_and_disarm_repair_a_bad_file_and_keep_a_copy(tmp_path, command, armed):
    store = StateStore(tmp_path / "state.json")
    store.path.write_bytes(b"[]")

    getattr(store, command)()

    assert store.repaired
    assert (tmp_path / "state.json.bad").read_bytes() == b"[]"
    assert json.loads(store.path.read_text(encoding="utf-8"))["armed"] is armed
    assert store.problem is None


def test_start_disarmed_when_the_file_cannot_be_written(tmp_path, monkeypatch, caplog):
    store = StateStore(tmp_path / "state.json")
    store.arm()

    def refuse(_state):
        raise PermissionError("read only")

    monkeypatch.setattr(store, "_write", refuse)
    store.start_disarmed()

    assert store.load().armed is False  # although the file still says armed
    assert "Cannot write the state file" in caplog.text

    time.sleep(0.05)
    StateStore(store.path).arm()  # a later, successful `spy arm` counts again
    assert store.load().armed is True
