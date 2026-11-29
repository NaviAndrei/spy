"""Screenshot capture and system/location details gathered at trigger time."""
from __future__ import annotations

import logging
import platform
import socket
import time
from dataclasses import dataclass
from pathlib import Path

import requests

log = logging.getLogger("spy.capture")


@dataclass(frozen=True)
class AlertDetails:
    timestamp: str  # human-readable, local time
    hostname: str
    public_ip: str
    location: str  # e.g. "Bucharest, Romania" or "unavailable"


def gather_details() -> AlertDetails:
    return AlertDetails(
        timestamp=time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        hostname=platform.node() or socket.gethostname(),
        public_ip=_public_ip(),
        location=_geolocation(),
    )


def _ipinfo() -> dict:
    resp = requests.get("https://ipinfo.io/json", timeout=4)
    resp.raise_for_status()
    return resp.json()


_ipinfo_cache: dict | None = None


def _get_ipinfo_cached() -> dict:
    global _ipinfo_cache
    if _ipinfo_cache is None:
        try:
            _ipinfo_cache = _ipinfo()
        except (requests.RequestException, ValueError) as e:
            log.warning("IP lookup failed: %s", type(e).__name__)
            _ipinfo_cache = {}
    return _ipinfo_cache


def _public_ip() -> str:
    return _get_ipinfo_cached().get("ip", "unavailable")


def _geolocation() -> str:
    info = _get_ipinfo_cached()
    city = info.get("city")
    country = info.get("country")
    if city and country:
        return f"{city}, {country}"
    return "unavailable"


def take_screenshot(out_path: Path) -> Path | None:
    """Capture the full virtual screen to `out_path` (PNG). Returns the path,
    or None if capture failed (e.g. no display available -- e.g. headless
    test environment)."""
    try:
        import mss
        import mss.tools
    except ImportError:
        log.warning("Screenshot skipped: mss is not installed")
        return None

    try:
        with mss.mss() as sct:
            monitor = sct.monitors[0]  # 0 = full virtual screen, all monitors
            shot = sct.grab(monitor)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            mss.tools.to_png(shot.rgb, shot.size, output=str(out_path))
        return out_path
    except Exception:
        log.warning("Screenshot capture failed", exc_info=True)
        return None
