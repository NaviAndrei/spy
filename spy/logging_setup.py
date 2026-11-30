"""Application logging: rotating JSON-lines file plus crash capture.

Files rotate by size, and lines older than 30 days are dropped by
`expire_logs`, so only while spy is running.

Only `spy run` calls `setup_logging`. Windows can't rename a log file another
process holds open, so a single writer keeps rotation working; a second `run`
that is turned away only appends one line. Console output is
added only when there is a console (`pythonw` has no stderr).
"""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import uuid
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from types import TracebackType

from spy.config import app_data_dir

MAX_BYTES = 1_000_000
BACKUP_COUNT = 5
LOG_RETENTION_SECONDS = 30 * 86400.0

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_STANDARD_ATTRS = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


def default_log_path() -> Path:
    return app_data_dir() / "logs" / "spy.log"


def redact(text: str) -> str:
    """Mask email addresses, which SMTP errors tend to echo back."""
    return _EMAIL.sub("<email>", text)


def _clean(value: object) -> object:
    """Redact a logged field, including objects and containers that would
    otherwise be turned into text only when the line is serialised."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        return {redact(str(key)): _clean(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_clean(item) for item in value]
    return redact(str(value))


class JsonFormatter(logging.Formatter):
    """One JSON object per line. Fields passed via `extra=` become keys."""

    def __init__(self, run_id: str):
        super().__init__()
        self.run_id = run_id

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created).astimezone().isoformat(
                timespec="milliseconds"
            ),
            "level": record.levelname,
            "logger": record.name,
            "run_id": self.run_id,
            "thread": record.threadName,
            "msg": redact(record.getMessage()),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD_ATTRS:
                entry[key] = _clean(value)
        if record.exc_info:
            entry["exception"] = redact(self.formatException(record.exc_info))
        return json.dumps(entry)


class ExpiringFileHandler(RotatingFileHandler):
    """Rotates by size and, on request, drops lines past their retention time."""

    _expiry_failing = False

    def expire(self, now: float) -> None:
        cutoff = now - LOG_RETENTION_SECONDS
        current = Path(self.baseFilename)
        backups = [Path(f"{current}.{n}") for n in range(1, self.backupCount + 1)]
        failure = None
        self.acquire()  # no line may be written while the file is replaced
        try:
            for path in [current, *backups]:
                try:
                    if not _starts_before(path, cutoff):
                        continue
                    if path == current and self.stream is not None:
                        self.stream.close()
                        self.stream = None  # the next line reopens it
                    _keep_lines_since(path, cutoff)
                except OSError as e:
                    failure = e  # for example held open by another program
        finally:
            self.release()
        if failure is not None and not self._expiry_failing:
            logging.getLogger("spy.logging").warning(
                "Cannot remove old log lines: %s", type(failure).__name__
            )
        self._expiry_failing = failure is not None


def _is_newer(line: bytes, cutoff: float) -> bool:
    try:
        return datetime.fromisoformat(json.loads(line)["ts"]).timestamp() > cutoff
    except (ValueError, KeyError, TypeError):
        return False  # unknown age: treat as old


def _starts_before(path: Path, cutoff: float) -> bool:
    """Lines are appended in time order, so the first one is the oldest."""
    try:
        with path.open("rb") as stream:
            first = stream.readline()
    except FileNotFoundError:
        return False
    return bool(first) and not _is_newer(first, cutoff)


def _keep_lines_since(path: Path, cutoff: float) -> None:
    kept = [x for x in path.read_bytes().splitlines(keepends=True) if _is_newer(x, cutoff)]
    if not kept:
        path.unlink()
        return
    tmp = Path(f"{path}.tmp")
    try:
        tmp.write_bytes(b"".join(kept))
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def expire_logs(now: float) -> None:
    """Apply retention to the log this process writes. Does nothing in commands
    that don't log, so there is only ever one writer."""
    for handler in logging.getLogger().handlers:
        if isinstance(handler, ExpiringFileHandler):
            handler.expire(now)


def log_beside_writer(message: str, log_path: Path | None = None) -> None:
    """Add one warning to a log that another process may be writing. Appends
    only: rotating or expiring the file is left to that process."""
    try:
        handler = logging.FileHandler(log_path or default_log_path(), encoding="utf-8")
    except OSError:
        return  # no log to add to; the caller also prints the message
    handler.setFormatter(JsonFormatter(uuid.uuid4().hex[:8]))
    handler.handle(
        logging.LogRecord("spy.cli", logging.WARNING, __file__, 0, message, None, None)
    )
    handler.close()


def setup_logging(log_path: Path | None = None) -> None:
    """Attach handlers and crash hooks. A log file that can't be opened never
    stops the app."""
    log_path = log_path or default_log_path()
    handlers: list[logging.Handler] = []
    file_error: OSError | None = None

    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = ExpiringFileHandler(
            log_path, maxBytes=MAX_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
        )
        file_handler.setFormatter(JsonFormatter(uuid.uuid4().hex[:8]))
        handlers.append(file_handler)
    except OSError as e:
        file_error = e

    if sys.stderr is not None:
        console = logging.StreamHandler()
        console.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        handlers.append(console)

    # Third-party libraries stay at WARNING; set_level() controls spy's own.
    logging.basicConfig(level=logging.WARNING, handlers=handlers, force=True)
    set_level("INFO")
    # A failing handler must not print to a stderr that may not exist.
    logging.raiseExceptions = False
    _install_excepthooks()

    if file_error is not None:
        logging.getLogger("spy.logging").error("Cannot open log file: %s", file_error)


def set_level(level: str) -> None:
    logging.getLogger("spy").setLevel(level)


def _install_excepthooks() -> None:
    """Record crashes that would otherwise vanish under `pythonw`."""
    log = logging.getLogger("spy.crash")

    def on_uncaught(
        exc_type: type[BaseException], exc: BaseException, tb: TracebackType | None
    ) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc, tb)
            return
        log.critical("Unhandled exception", exc_info=(exc_type, exc, tb))

    def on_thread_uncaught(args: threading.ExceptHookArgs) -> None:
        name = args.thread.name if args.thread else "unknown"
        log.critical(
            "Unhandled exception in thread %s",
            name,
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
        )

    sys.excepthook = on_uncaught
    threading.excepthook = on_thread_uncaught
