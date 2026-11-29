"""Optional system-tray icon with Arm / Disarm / Status / Quit.

Runs in the same process as the background poll loop (spy.service.run_forever
runs on a daemon thread; the tray's own event loop owns the main thread, which
pystray requires on some platforms).
"""
from __future__ import annotations

import logging
import threading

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


def run_tray(store: StateStore) -> None:
    """Blocks, running the tray icon's event loop on the current thread."""
    import pystray
    from pystray import MenuItem as Item

    def is_armed(_item=None) -> bool:
        return store.load().armed

    def on_arm(icon, item):
        store.arm()
        log.info("Arm clicked in tray")
        icon.update_menu()

    def on_disarm(icon, item):
        store.disarm()
        log.info("Disarm clicked in tray")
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

    icon = pystray.Icon("spy", _make_icon_image(), "spy", menu)
    icon.run()


def run_tray_in_background_thread(store: StateStore) -> threading.Thread | None:
    """Best-effort: start the tray on a thread. Returns None (and logs) if
    pystray isn't available, so `spy run` still works headless."""
    try:
        import pystray  # noqa: F401
    except ImportError:
        log.warning("pystray not installed; running headless (CLI-only, no tray icon)")
        return None

    t = threading.Thread(target=run_tray, args=(store,), daemon=True)
    t.start()
    return t
