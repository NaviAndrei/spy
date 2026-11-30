import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import spy.__main__ as cli
from spy.config import ConfigError
from spy.instance import AlreadyRunning, InstanceLock, default_lock_path
from spy.logging_setup import default_log_path
from spy.state import StateStore, default_state_path

REPO = Path(__file__).resolve().parents[1]


def test_second_lock_is_refused_until_the_first_is_released(tmp_path):
    first = InstanceLock(tmp_path / "spy" / "spy.lock")
    second = InstanceLock(first.path)
    first.acquire()

    for _ in range(2):  # a refused attempt must not weaken the holder's lock
        with pytest.raises(AlreadyRunning):
            second.acquire()

    first.release()
    first.release()  # releasing twice is harmless
    second.acquire()
    second.release()


def test_lock_file_left_by_an_earlier_run_does_not_block(tmp_path):
    path = tmp_path / "spy.lock"
    path.write_bytes(b"left over")
    lock = InstanceLock(path)
    lock.acquire()
    lock.release()
    assert path.read_bytes() == b"left over"


def test_lock_of_a_killed_process_is_free_again(tmp_path):
    path = tmp_path / "spy.lock"
    code = (
        "import os, sys, time; from pathlib import Path; "
        "from spy.instance import InstanceLock; "
        "lock = InstanceLock(Path(sys.argv[1])); lock.acquire(); "
        "print(os.getpid(), flush=True); time.sleep(60)"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", code, str(path)], cwd=REPO, stdout=subprocess.PIPE, text=True
    )
    try:
        pid = int(holder.stdout.readline())  # a venv launcher has another pid
        with pytest.raises(AlreadyRunning):
            InstanceLock(path).acquire()
        os.kill(pid, signal.SIGTERM)  # on Windows: ended at once, no cleanup
        holder.wait(timeout=10)
    finally:
        holder.kill()
        holder.stdout.close()

    lock = InstanceLock(path)
    deadline = time.monotonic() + 5  # Windows may take a moment to drop it
    while True:
        try:
            lock.acquire()
            break
        except AlreadyRunning:
            assert time.monotonic() < deadline, "lock still held by a dead process"
            time.sleep(0.1)
    lock.release()


def test_second_run_exits_without_changing_anything(monkeypatch, capsys):
    store = StateStore(default_state_path())
    store.arm()
    default_log_path().parent.mkdir(parents=True)
    default_log_path().write_text('{"msg": "from the first copy"}\n', encoding="utf-8")
    monkeypatch.setattr(cli, "_watch", lambda: pytest.fail("the watcher was started"))
    running = InstanceLock(default_lock_path())
    running.acquire()
    try:
        assert cli.main(["run"]) == 1
    finally:
        running.release()

    assert store.load().armed
    assert "already running" in capsys.readouterr().err
    first, second = default_log_path().read_text(encoding="utf-8").splitlines()
    assert json.loads(first)["msg"] == "from the first copy"
    assert "already running" in json.loads(second)["msg"]
    assert json.loads(second)["level"] == "WARNING"


def test_run_releases_the_lock_when_it_ends(monkeypatch):
    def broken_config():
        raise ConfigError("no config")

    monkeypatch.setattr(cli, "setup_logging", lambda: None)
    monkeypatch.setattr(cli, "load_config", broken_config)

    assert cli.main(["run"]) == 1

    after = InstanceLock(default_lock_path())
    after.acquire()
    after.release()


def test_run_refuses_if_the_lock_file_cannot_be_used(monkeypatch, capsys):
    default_lock_path().mkdir(parents=True)  # a folder where the file should be
    monkeypatch.setattr(cli, "_watch", lambda: pytest.fail("the watcher was started"))

    assert cli.main(["run"]) == 1

    assert "lock" in capsys.readouterr().err
