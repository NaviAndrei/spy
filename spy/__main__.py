"""spy CLI.

Usage:
    python -m spy run          # start the background watcher (+ tray icon if available)
    python -m spy run --engine v2  # preview of the new engine
    python -m spy arm          # arm: activity from now on will trigger an alert
    python -m spy disarm       # disarm: stop alerting
    python -m spy status       # watcher health, armed state, last alert, autostart
    python -m spy erase --all  # delete all queued alerts and screenshots
    python -m spy verify       # check the v2 evidence chain (read-only)
    python -m spy test-email   # send a test email to verify SMTP settings
    python -m spy set-password # store the Gmail App Password encrypted
"""
from __future__ import annotations

import argparse
import getpass
import logging
import platform
import sys
import threading
import time
import warnings
from collections import Counter

from spy import __version__, vault
from spy.autostart import shortcut_path
from spy.banner import Banner
from spy.config import (
    PLAIN_TEXT_WARNING,
    ConfigError,
    find_config,
    load_config,
    password_status,
    plaintext_password,
    remove_plaintext_password,
)
from spy.delivery import start_delivery
from spy.detector import get_default_detector
from spy.engine import run_engine
from spy.health import Health, HealthReporter, default_health_path, read_health
from spy.instance import AlreadyRunning, InstanceLock, default_lock_path
from spy.logging_setup import (
    default_log_path,
    log_beside_writer,
    set_level,
    setup_logging,
)
from spy.notifier import send_test_email
from spy.outbox import (
    Outbox,
    default_outbox_path,
    erasable_files,
    erase,
    file_kind,
)
from spy.service import run_forever, start_sender
from spy.state import StateStore, default_state_path
from spy.store import (
    Store,
    StoreError,
    default_database_path,
    unsent_summary,
    verify_store,
)

# Not __name__: under `python -m` that is "__main__", outside the spy logger.
log = logging.getLogger("spy.cli")


def _store() -> StateStore:
    return StateStore(default_state_path())


def cmd_arm(_args: argparse.Namespace) -> int:
    return _switch(armed=True)


def cmd_disarm(_args: argparse.Namespace) -> int:
    return _switch(armed=False)


def _switch(armed: bool) -> int:
    """Says "Armed" or "Disarmed" only once it has been written."""
    store = _store()
    try:
        state = store.arm() if armed else store.disarm()
    except OSError as e:
        verb = "arm" if armed else "disarm"
        print(f"Could not {verb}: {e}", file=sys.stderr)
        return 1
    if store.repaired:
        message = f"The state file was unreadable and was replaced ({store.repaired})."
        log_beside_writer(message)
        print(message)
    print(f"{'Armed' if armed else 'Disarmed'}. (armed={state.armed})")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    store = _store()
    state = store.load()
    if store.problem:
        print(f"armed: UNKNOWN (state file unreadable: {store.problem})")
        print("last alert: unknown")
    else:
        print(f"armed: {state.armed}")
        print(f"last alert: {_when(state.last_alert_ts)}")
    health = read_health(default_health_path())
    if health is not None and health.is_alive(time.time()):
        print(f"watcher: running (pid {health.pid})")
        if store.problem or health.state_problem:
            _print_watcher_state(health)
        if health.last_send_ok is not None:
            print(f"last send: {'ok' if health.last_send_ok else 'FAILED'}")
    else:
        print("watcher: NOT running")
    print(f"pending alerts: {Outbox(default_outbox_path()).count()}")
    _print_v2_queue()
    print(f"autostart: {_autostart()}")
    print(f"password: {password_status()}")
    print(f"log file: {default_log_path()}")
    return 0


def _print_v2_queue() -> None:
    """Nothing is printed for someone who never ran the v2 preview."""
    summary = unsent_summary(default_database_path())
    if summary is None:
        return
    count, error = summary
    print(f"v2 incidents waiting to send: {count}")
    if error == "SMTPAuthenticationError":
        print("v2 last send error: the mail server rejected the App Password")
        print("  set it again with: python -m spy set-password")
    elif error:
        print(f"v2 last send error: {error}")


def _when(timestamp: float) -> str:
    if not timestamp:
        return "never"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
    except (OverflowError, OSError, ValueError):
        return "unknown"


def _print_watcher_state(health: Health) -> None:
    if health.armed is None:
        print("watcher holds: unknown (restart the watcher so it reports this)")
    else:
        print(f"watcher holds: {'armed' if health.armed else 'disarmed'}")
    if health.state_problem:
        print(f"watcher state problem: {health.state_problem}")


def _autostart() -> str:
    path = shortcut_path()
    if path is None:
        return "unknown (no Windows Startup folder)"
    return "installed" if path.is_file() else "NOT installed (see install_startup.ps1)"


def cmd_verify(args: argparse.Namespace) -> int:
    """0 if all that could be checked holds, 1 otherwise."""
    try:
        report = verify_store(default_database_path(), args.expect)
    except StoreError as e:
        print(f"Not checked: {e}", file=sys.stderr)
        return 1
    print(report.message)
    return 0 if report.ok else 1


class _Expect(argparse.Action):
    """SEQ HASH, checked here so that a wrong value is a usage error."""

    def __call__(self, parser, namespace, values, option_string=None):
        seq, digest = values[0], values[1].lower()
        if not (seq.isascii() and seq.isdigit() and int(seq) > 0):
            parser.error("--expect: SEQ must be a positive whole number")
        if len(digest) != 64 or set(digest) - set("0123456789abcdef"):
            parser.error("--expect: HASH must be 64 hexadecimal characters")
        setattr(namespace, self.dest, (int(seq), digest))


def cmd_erase(_args: argparse.Namespace) -> int:
    paths = erasable_files(default_outbox_path())
    if not paths:
        print("Nothing to erase.")
        return 0
    print(f"This permanently deletes {len(paths)} file(s): {_counts(paths)}.")
    print("Alerts not yet emailed will never be sent.")
    try:
        answer = input("Type yes to erase: ")
    except (EOFError, KeyboardInterrupt):
        answer = ""
    if answer.strip().lower() != "yes":
        print("Nothing was erased.")
        return 1

    # Listed again: the watcher may have added or sent something meanwhile.
    erased, failed = erase(erasable_files(default_outbox_path()))
    print(f"Erased {len(erased)} file(s): {_counts(erased)}.")
    print("Not removed: log files, and alert emails already in your mailbox.")
    for path in failed:
        print(f"Could not delete: {path}", file=sys.stderr)
    return 1 if failed else 0


def _counts(paths: list) -> str:
    counts = Counter(file_kind(path) for path in paths)
    return ", ".join(f"{kind}: {n}" for kind, n in sorted(counts.items())) or "none"


def cmd_test_email(_args: argparse.Namespace) -> int:
    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 1
    if cfg.plaintext_left:
        print(f"Warning: {PLAIN_TEXT_WARNING}", file=sys.stderr)
    print(f"Sending test email to {cfg.email.recipient} ...")
    send_test_email(cfg.email)
    print("Sent. Check your inbox.")
    return 0


def cmd_set_password(args: argparse.Namespace) -> int:
    """The password is never an argument, never printed and never logged."""
    try:
        if args.from_config:
            return _import_password()
        return _ask_password()
    except (ConfigError, vault.VaultError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


def _ask_password() -> int:
    value = _read_hidden()
    if value is None:
        return 1
    problem = _password_problem(value)
    if problem:
        print(f"Nothing was stored: {problem}.", file=sys.stderr)
        return 1
    print(f"Stored encrypted in {vault.store(value)}.")
    if _config_holds_password():
        print("config.toml still has a plain-text password line. Delete it, or run")
        print("`python -m spy set-password --from-config` to have it removed.")
    _print_next_steps()
    return 0


def _read_hidden() -> str | None:
    """Typed without echo, or not at all."""
    if sys.stdin is None or not sys.stdin.isatty():
        print("Nothing was stored: run this in a console window.", file=sys.stderr)
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)  # would echo
            return getpass.getpass("Gmail App Password (not shown): ").strip()
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        print("\nNothing was stored.", file=sys.stderr)
        return None


def _password_problem(value: str) -> str | None:
    if not value:
        return "nothing was entered"
    if value == "xxxx xxxx xxxx xxxx":
        return "that is the placeholder from the example file"
    if not (value.isascii() and value.isprintable()):
        return "it has characters an App Password cannot have (did the paste fail?)"
    return None


def _import_password() -> int:
    path = find_config()
    value = plaintext_password(path)
    if not value:
        print(f"No plain-text password in {path}. Nothing to do.")
        return 0
    problem = _password_problem(value)
    if problem:
        print(f"Nothing was changed: {problem}.", file=sys.stderr)
        return 1

    try:
        stored = vault.load()
    except vault.VaultError:
        stored = None  # unusable anyway: replace it
    if stored is not None and stored != value:
        print("A different password is already stored.")
        if _confirmed("Type yes to replace it with the one in config.toml: "):
            stored = None
    if stored is None:
        print(f"Stored encrypted in {vault.store(value)}.")

    print(f"{path} still holds the password in plain text.")
    if not _confirmed("Type yes to remove that line: "):
        print("config.toml was not changed.")
    elif remove_plaintext_password(path):
        print("Removed. No backup was made.")
        print("Old copies may survive on disk or in backups: revoke this App Password,")
        print("create a new one and run `python -m spy set-password`.")
    else:
        print("Could not remove it safely. config.toml was not changed:", file=sys.stderr)
        print("delete the app_password line by hand.", file=sys.stderr)
        return 1
    _print_next_steps()
    return 0


def _confirmed(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() == "yes"
    except (EOFError, KeyboardInterrupt):
        return False


def _config_holds_password() -> bool:
    try:
        return bool(plaintext_password(find_config()))
    except ConfigError:
        return False


def _print_next_steps() -> None:
    health = read_health(default_health_path())
    if health is not None and health.is_alive(time.time()):
        print("The running watcher keeps the old value: Quit it in the tray and start it again.")
    print("Check it with: python -m spy test-email")


def cmd_run(args: argparse.Namespace) -> int:
    # Before anything else: a second copy must not disarm, or touch the queue.
    lock = InstanceLock(default_lock_path())
    try:
        lock.acquire()
    except AlreadyRunning:
        return _refuse_to_run("spy is already running, so this copy is exiting")
    except OSError as e:
        return _refuse_to_run(f"spy cannot use its lock file: {type(e).__name__}")
    try:
        return _watch(getattr(args, "engine", "v1"))
    finally:
        lock.release()


def _refuse_to_run(message: str) -> int:
    log_beside_writer(message)  # under pythonw this is the only trace
    print(message, file=sys.stderr)
    return 1


def _open_database() -> Store | None:
    """The v2 database, or None with the reason logged and printed."""
    path = default_database_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return Store(path)
    except (StoreError, OSError) as e:
        log.error("Cannot use the v2 database: %s", e)
        print(f"Cannot use the v2 database: {e}", file=sys.stderr)
        return None


def _watch(engine: str) -> int:
    setup_logging()
    try:
        cfg = load_config()
    except ConfigError as e:
        log.error("Config error: %s", e)
        return 1
    set_level(cfg.logging.level)
    log.info(
        "spy starting",
        extra={
            "version": __version__,
            "python": platform.python_version(),
            "os": platform.platform(),
            "config_path": str(cfg.path),
            "executable": sys.executable,
            "password_source": cfg.password_source,
            "poll_interval_seconds": cfg.detector.poll_interval_seconds,
            "cooldown_seconds": cfg.alert.cooldown_seconds,
            "arm_delay_seconds": cfg.alert.arm_delay_seconds,
            "alert_delay_seconds": cfg.alert.alert_delay_seconds,
        },
    )
    if cfg.plaintext_left:
        log.warning(PLAIN_TEXT_WARNING)
    database = None
    if engine == "v2":
        database = _open_database()
        if database is None:
            return 1
        log.warning(
            "Engine v2 is a preview: no email cap and no expiry of its data yet"
        )

    store = _store()
    store.start_disarmed()  # the armed state persists on disk; never start armed
    detector = get_default_detector()
    health = HealthReporter(default_health_path())

    # Poll loop runs on a background thread; tray (if available) owns the
    # main thread, since some tray backends require that.
    stop = threading.Event()
    outbox = Outbox(default_outbox_path())
    if database is None:
        target, args, name = (
            run_forever,
            (detector, store, cfg, outbox, health, stop),
            "watcher",
        )
    else:
        # What v1 already queued is still sent and still expires.
        start_sender(cfg, outbox, health, stop)
        start_delivery(cfg, database, health, stop)
        target, args, name = (
            run_engine,
            (detector, store, cfg, database, health, stop),
            "engine",
        )
    poll_thread = threading.Thread(target=target, args=args, name=name, daemon=True)
    poll_thread.start()

    # After the disarm above: never shows a stale state.
    banner = Banner(store, detector, cfg.alert.arm_delay_seconds)
    banner.start()

    from spy.tray import run_tray

    try:
        try:
            run_tray(store)  # blocks until Quit; falls through if pystray missing
        except ImportError:
            log.warning(
                "Tray unavailable, running headless; use `python -m spy arm|disarm|status`",
                exc_info=True,
            )
            try:
                while poll_thread.is_alive():
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
    finally:
        stop.set()
        poll_thread.join(timeout=2)  # no heartbeat after health.stop()
        banner.stop()
        health.stop()
        log.info("spy stopped")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spy", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="Start the background watcher + tray icon")
    run_parser.add_argument(
        "--engine",
        choices=("v1", "v2"),
        default="v1",
        help="v2 is a preview: no email cap and no expiry of its data yet",
    )
    run_parser.set_defaults(func=cmd_run)
    sub.add_parser("arm", help="Arm: trigger an alert on the next activity").set_defaults(
        func=cmd_arm
    )
    sub.add_parser("disarm", help="Disarm: stop alerting").set_defaults(func=cmd_disarm)
    sub.add_parser("status", help="Show current armed/disarmed state").set_defaults(
        func=cmd_status
    )
    erase_parser = sub.add_parser(
        "erase", help="Delete queued alerts, screenshots and leftover files"
    )
    erase_parser.add_argument(
        "--all", action="store_true", required=True, help="Erase everything stored"
    )
    erase_parser.set_defaults(func=cmd_erase)
    verify_parser = sub.add_parser(
        "verify", help="Check the v2 evidence chain (read-only)"
    )
    verify_parser.add_argument(
        "--expect",
        nargs=2,
        metavar=("SEQ", "HASH"),
        action=_Expect,
        help="Values from an alert mail; exposes removed newest records",
    )
    verify_parser.set_defaults(func=cmd_verify)
    sub.add_parser("test-email", help="Send a test email to verify SMTP config").set_defaults(
        func=cmd_test_email
    )
    password_parser = sub.add_parser(
        "set-password", help="Store the Gmail App Password encrypted"
    )
    password_parser.add_argument(
        "--from-config",
        action="store_true",
        help="Move the plain-text password out of config.toml",
    )
    password_parser.set_defaults(func=cmd_set_password)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
