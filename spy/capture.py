"""Screenshot capture and system/location details gathered at trigger time."""
from __future__ import annotations

import logging
import platform
import socket
import threading
import time
from dataclasses import dataclass, replace

import requests

log = logging.getLogger("spy.capture")

# Longest an alert waits for its location. The `timeout` of requests limits each
# connect and read, not the whole call, and not the DNS lookup.
LOOKUP_DEADLINE_SECONDS = 6.0


@dataclass(frozen=True)
class AlertDetails:
    timestamp: str  # human-readable, local time
    hostname: str
    public_ip: str
    location: str  # e.g. "Bucharest, Romania" or "unavailable"


def local_details() -> AlertDetails:
    """What is known without the network. The location is filled in later."""
    return AlertDetails(
        timestamp=time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        hostname=platform.node() or socket.gethostname(),
        public_ip="unavailable",
        location="unavailable",
    )


def locate(details: AlertDetails) -> AlertDetails:
    """`details` with the public IP and location, as far as they can be found."""
    info = _bounded_lookup()  # fresh per alert: the laptop may have moved networks
    city = info.get("city")
    country = info.get("country")
    return replace(
        details,
        public_ip=info.get("ip", "unavailable"),
        location=f"{city}, {country}" if city and country else "unavailable",
    )


def _bounded_lookup() -> dict:
    """`_lookup_ip` with a limit on the total time. A call that overruns is left
    behind on a daemon thread, which cannot hold up the program's exit."""
    result: list[dict] = []
    worker = threading.Thread(
        target=lambda: result.append(_lookup_ip()), name="ip-lookup", daemon=True
    )
    worker.start()
    worker.join(LOOKUP_DEADLINE_SECONDS)
    if worker.is_alive():
        log.warning("IP lookup gave no answer in time")
    return result[0] if result else {}


def _lookup_ip() -> dict:
    """IP details from ipinfo.io, or an empty dict if the lookup fails."""
    try:
        resp = requests.get("https://ipinfo.io/json", timeout=4)
        resp.raise_for_status()
        info = resp.json()
    except (requests.RequestException, ValueError) as e:
        log.warning("IP lookup failed: %s", type(e).__name__)
        return {}
    return info if isinstance(info, dict) else {}


def take_screenshot() -> bytes | None:
    """Capture the full virtual screen as PNG bytes, or None if capture failed
    (e.g. no display). Nothing is written to disk: the outbox encrypts it."""
    try:
        import mss
        import mss.tools
    except ImportError:
        log.warning("Screenshot skipped: mss is not installed")
        return None

    try:
        with mss.MSS() as sct:
            monitor = sct.monitors[0]  # 0 = full virtual screen, all monitors
            shot = sct.grab(monitor)
            return mss.tools.to_png(shot.rgb, shot.size)
    except Exception:
        log.warning("Screenshot capture failed", exc_info=True)
        return None
