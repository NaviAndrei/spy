"""Only one watcher may use a spy data folder at a time.

Two watchers share `state.json` and the queue: the second one disarms the first
at start, and both work on the same queued alerts, which has lost alerts. So
`spy run` locks one byte of `spy.lock` and keeps the file open for as long as it
runs. The operating system drops the lock when the process ends, however it
ends, so a crash never leaves spy locked out. The file itself stays behind and
means nothing on its own.
"""

from __future__ import annotations

import os
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from spy.config import app_data_dir

if sys.platform == "win32":
    import msvcrt

    def _lock(fd: int) -> None:
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # one byte, don't wait

    def _unlock(fd: int) -> None:
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

else:  # development and tests elsewhere
    import fcntl

    def _lock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


class AlreadyRunning(Exception):
    """Another process holds the lock."""


class InstanceLock:
    def __init__(self, path: Path):
        self.path = path
        self._fd: int | None = None

    def acquire(self) -> None:
        """Take the lock without waiting. Raises AlreadyRunning if it is taken,
        or another OSError if the lock file cannot be used at all."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Opening does not truncate or write, so it cannot disturb the holder.
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT)
        try:
            _lock(fd)
        except (PermissionError, BlockingIOError) as e:  # Windows, elsewhere
            os.close(fd)
            raise AlreadyRunning from e
        except OSError:
            os.close(fd)
            raise
        self._fd = fd

    def release(self) -> None:
        if self._fd is None:
            return
        fd, self._fd = self._fd, None
        try:
            _unlock(fd)
        finally:
            os.close(fd)


@contextmanager
def file_lock(path: Path, timeout: float):
    """Hold the lock at `path` for a short piece of work, waiting for it up to
    `timeout` seconds. Raises TimeoutError, or another OSError if the lock file
    cannot be used."""
    lock = InstanceLock(path)
    deadline = time.monotonic() + timeout
    while True:
        try:
            lock.acquire()
            break
        except AlreadyRunning:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{path.name} stayed locked") from None
            time.sleep(0.005)
    try:
        yield
    finally:
        lock.release()


def default_lock_path() -> Path:
    return app_data_dir() / "spy.lock"
