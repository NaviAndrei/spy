"""spy CLI.

Usage:
    python -m spy run          # start the background watcher (+ tray icon if available)
    python -m spy arm          # arm: activity from now on will trigger an alert
    python -m spy disarm       # disarm: stop alerting
    python -m spy status       # show armed/disarmed + last alert time
    python -m spy test-email   # send a test email to verify SMTP settings
"""
from __future__ import annotations

import argparse
import logging
import sys
import threading
import time

from spy.config import ConfigError, load_config
from spy.detector import get_default_detector
from spy.notifier import send_test_email
from spy.service import run_forever
from spy.state import StateStore, default_state_path


def _store() -> StateStore:
    return StateStore(default_state_path())


def cmd_arm(_args: argparse.Namespace) -> int:
    state = _store().arm()
    print(f"Armed. (armed={state.armed})")
    return 0


def cmd_disarm(_args: argparse.Namespace) -> int:
    state = _store().disarm()
    print(f"Disarmed. (armed={state.armed})")
    return 0


def cmd_status(_args: argparse.Namespace) -> int:
    state = _store().load()
    print(f"armed: {state.armed}")
    if state.last_alert_ts:
        last = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(state.last_alert_ts))
        print(f"last alert: {last}")
    else:
        print("last alert: never")
    return 0


def cmd_test_email(_args: argparse.Namespace) -> int:
    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 1
    print(f"Sending test email to {cfg.email.recipient} ...")
    send_test_email(cfg.email)
    print("Sent. Check your inbox.")
    return 0


def cmd_run(_args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 1

    store = _store()
    store.disarm()  # the armed state persists on disk; never start armed
    detector = get_default_detector()

    # Poll loop runs on a background thread; tray (if available) owns the
    # main thread, since some tray backends require that.
    poll_thread = threading.Thread(
        target=run_forever, args=(detector, store, cfg), daemon=True
    )
    poll_thread.start()

    from spy.tray import run_tray

    try:
        run_tray(store)  # blocks until Quit; falls through if pystray missing
    except ImportError:
        print("Tray icon unavailable (pystray not installed) -- running headless.")
        print("Use `spy arm` / `spy disarm` / `spy status` from another terminal.")
        try:
            while poll_thread.is_alive():
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spy", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("run", help="Start the background watcher + tray icon").set_defaults(
        func=cmd_run
    )
    sub.add_parser("arm", help="Arm: trigger an alert on the next activity").set_defaults(
        func=cmd_arm
    )
    sub.add_parser("disarm", help="Disarm: stop alerting").set_defaults(func=cmd_disarm)
    sub.add_parser("status", help="Show current armed/disarmed state").set_defaults(
        func=cmd_status
    )
    sub.add_parser("test-email", help="Send a test email to verify SMTP config").set_defaults(
        func=cmd_test_email
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
