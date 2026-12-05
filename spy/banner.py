"""The monitoring notice: a banner at the top of the screen, shown at the first
activity after arming and kept until disarm.

It tells whoever sits down that the computer is monitored. All Tk calls stay on
the banner's own thread, because the tray owns the main thread. It covers the
primary monitor only, and nothing can draw it on the lock screen.
"""
from __future__ import annotations

import gc
import logging
import threading
import time

from spy.detector import Detector
from spy.state import StateStore

log = logging.getLogger("spy.banner")

NOTICE = (
    "MONITORED: spy is armed. Using this computer records a screenshot, the time, "
    "the computer name, IP address and approximate location, and emails them to the owner."
)
# Windows cuts tray tooltips off at 127 characters.
TOOLTIP_ARMED = "spy: ARMED. This computer is monitored: screen, time and location are recorded."
TOOLTIP_DISARMED = "spy: disarmed"
TOOLTIP_ARMED_UNREADABLE = (
    "spy: ARMED, state file unreadable. This computer is monitored."
)
TOOLTIP_DISARMED_UNREADABLE = "spy: disarmed, state file unreadable"
POLL_MS = 500


class Banner:
    def __init__(self, store: StateStore, detector: Detector, arm_delay_seconds: float):
        self.store = store
        self.detector = detector
        self.arm_delay_seconds = arm_delay_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="banner", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2)

    def _run(self) -> None:
        try:
            self._show_after_activity()
        except Exception:
            log.exception("The monitoring notice cannot be shown")
        finally:
            gc.collect()  # free Tk objects on the thread that created them

    def _show_after_activity(self) -> None:
        import tkinter

        root = tkinter.Tk()
        root.withdraw()
        root.overrideredirect(True)  # no title bar, so no close button
        root.protocol("WM_DELETE_WINDOW", lambda: None)  # nor Alt+F4
        root.attributes("-topmost", True)
        tkinter.Label(
            root, text=NOTICE, bg="#b00020", fg="white", padx=20, pady=12,
            font=("Segoe UI", 14, "bold"), wraplength=1200,
        ).pack()
        shown = False
        armed_since: float | None = None

        def tick() -> None:
            nonlocal shown, armed_since
            if self._stop.is_set():
                root.destroy()
                return
            try:
                armed = self.store.load().armed
                if not armed:
                    armed_since = None
                elif armed_since is None:
                    armed_since = time.time()
                # Same rule as the watcher: input during the arming delay is
                # ignored. Once shown, the notice stays until disarm.
                visible = armed_since is not None and (
                    shown
                    or self.detector.last_activity_ts()
                    > armed_since + self.arm_delay_seconds
                )
                if visible and not shown:
                    root.update_idletasks()
                    left = (root.winfo_screenwidth() - root.winfo_reqwidth()) // 2
                    root.geometry(f"+{max(left, 0)}+0")
                    root.deiconify()
                    log.info("Monitoring notice shown")
                elif shown and not visible:
                    root.withdraw()
                    log.info("Monitoring notice hidden")
                if visible:
                    root.lift()  # stay above windows opened since
                shown = visible
            except Exception:
                log.warning("Could not update the monitoring notice", exc_info=True)
            root.after(POLL_MS, tick)

        tick()
        root.mainloop()
