"""Application logging: rotating JSON-lines file plus crash capture.

Only `spy run` calls this. Windows can't rename a log file another process
holds open, so a single writer keeps rotation working. Console output is
added only when there is a console (`pythonw` has no stderr).
"""
from __future__ import annotations

import json
import logging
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


def setup_logging(log_path: Path | None = None) -> None:
    """Attach handlers and crash hooks. A log file that can't be opened never
    stops the app."""
    log_path = log_path or default_log_path()
    handlers: list[logging.Handler] = []
    file_error: OSError | None = None

    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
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
