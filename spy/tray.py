"""Optional system-tray icon with Arm / Disarm / Status / Quit.

Runs in the same process as the background poll loop (spy.service.run_forever
runs on a daemon thread; the tray's own event loop owns the main thread, which
pystray requires on some platforms).
"""
from __future__ import annotations

import logging
import threading

from spy.banner import (
    TOOLTIP_ARMED,
    TOOLTIP_ARMED_UNREADABLE,
    TOOLTIP_DISARMED,
    TOOLTIP_DISARMED_UNREADABLE,
)
from spy.state import StateStore

log = logging.getLogger("spy.tray")


def _make_icon_image():
    from PIL import Image, ImageDraw

    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse((4, 4, size - 4, size - 4), fill=(200, 30, 30, 255))
    draw.ellipse((size // 2 - 8, size // 2 - 8, size // 2 + 8, size // 2 + 8), fill=(255, 255, 255, 255))
    return img


def tooltip_for(store: StateStore) -> str:
    armed = store.load().armed
    if store.problem:
        return TOOLTIP_ARMED_UNREADABLE if armed else TOOLTIP_DISARMED_UNREADABLE
    return TOOLTIP_ARMED if armed else TOOLTIP_DISARMED


def _switch(change, name: str) -> None:
    try:
        change()
    except OSError as e:
        log.error("%s clicked in tray, but the state could not be written: %s", name, e)
    else:
        log.info("%s clicked in tray", name)


def run_tray(store: StateStore) -> None:
    """Blocks, running the tray icon's event loop on the current thread."""
    import pystray
    from pystray import MenuItem as Item

    def is_armed(_item=None) -> bool:
        return store.load().armed

    def on_arm(icon, item):
        _switch(store.arm, "Arm")
        icon.update_menu()

    def on_disarm(icon, item):
        _switch(store.disarm, "Disarm")
        icon.update_menu()

    def on_quit(icon, item):
        log.info("Quit clicked in tray")
        icon.stop()

    def status_text(item):
        return "Armed" if is_armed() else "Disarmed"

    menu = pystray.Menu(
        Item(status_text, None, enabled=False),
        Item("Arm", on_arm, enabled=lambda item: not is_armed()),
        Item("Disarm", on_disarm, enabled=lambda item: is_armed()),
        Item("Quit", on_quit),
    )

    icon = pystray.Icon("spy", _make_icon_image(), tooltip_for(store), menu)
    stopped = threading.Event()

    def follow_state() -> None:  # the CLI can arm and disarm too
        while not stopped.wait(1.0):
            icon.title = tooltip_for(store)

    threading.Thread(target=follow_state, name="tooltip", daemon=True).start()
    try:
        icon.run()
    finally:
        stopped.set()
