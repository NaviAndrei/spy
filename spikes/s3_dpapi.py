"""Spike S3: DPAPI round trip under pythonw, before and after a reboot.

pythonw has no console, so each run appends a line to spike-s3.log in the
spy folder under APPDATA. Only a dummy value is encrypted.

    .venv/Scripts/pythonw.exe spikes/s3_dpapi.py protect   (before reboot)
    .venv/Scripts/pythonw.exe spikes/s3_dpapi.py check     (after reboot)
"""
from __future__ import annotations

import ctypes
import os
import sys
import time
from ctypes import wintypes
from pathlib import Path

DUMMY = b"spy spike S3 dummy value"
FOLDER = Path(os.environ["APPDATA"]) / "spy"
BLOB = FOLDER / "spike-s3.bin"
LOG = FOLDER / "spike-s3.log"
NO_PROMPT = 0x1  # CRYPTPROTECT_UI_FORBIDDEN


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(function_name: str, data: bytes) -> bytes:
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    source = DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = DataBlob()
    call = getattr(crypt32, function_name)
    if not call(ctypes.byref(source), None, None, None, None, NO_PROMPT, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)


def _uptime_seconds() -> int:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetTickCount64.restype = ctypes.c_ulonglong
    return int(kernel32.GetTickCount64() / 1000)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "check"
    FOLDER.mkdir(parents=True, exist_ok=True)
    try:
        if mode == "protect":
            BLOB.write_bytes(_dpapi("CryptProtectData", DUMMY))
            outcome = "protected" if DUMMY not in BLOB.read_bytes() else "FAILED: plaintext"
        else:
            same = _dpapi("CryptUnprotectData", BLOB.read_bytes()) == DUMMY
            rebooted = time.time() - _uptime_seconds() > BLOB.stat().st_mtime
            outcome = f"round trip {'OK' if same else 'FAILED'}, rebooted since protect: {rebooted}"
    except OSError as error:
        outcome = f"FAILED: {error}"
    line = (
        f"{time.strftime('%Y-%m-%d %H:%M:%S')} {mode}: {outcome} "
        f"(host {Path(sys.executable).name}, uptime {_uptime_seconds()} s)"
    )
    with LOG.open("a", encoding="utf-8") as stream:
        stream.write(line + "\n")
    return 0 if "FAILED" not in outcome else 1


if __name__ == "__main__":
    raise SystemExit(main())
