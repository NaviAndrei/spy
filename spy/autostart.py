"""Where the logon shortcut of spy lives.

`install_startup.ps1` puts `spy.lnk` in the user's Startup folder. Only the
presence of that file says "installed": not what it points to, and not whether
Windows has been told to skip it.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

SHORTCUT_NAME = "spy.lnk"


def shortcut_path() -> Path | None:
    """The shortcut's path, or None where there is no Windows Startup folder."""
    appdata = os.environ.get("APPDATA")
    if sys.platform != "win32" or not appdata:
        return None
    startup = Path(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
    return startup / SHORTCUT_NAME
