"""Encrypt data so that only this Windows account can read it back (DPAPI).

There is no key to manage and no fallback: where DPAPI is unavailable these
raise, so the caller never writes plaintext by mistake.
"""
from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes

_NO_PROMPT = 0x1  # CRYPTPROTECT_UI_FORBIDDEN


class ProtectError(Exception):
    """Data could not be encrypted or decrypted. The message holds no data."""


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def protect(data: bytes) -> bytes:
    return _dpapi("CryptProtectData", data)


def unprotect(blob: bytes) -> bytes:
    """Fails for damaged data and for data from another account or machine."""
    return _dpapi("CryptUnprotectData", blob)


def _dpapi(function_name: str, data: bytes) -> bytes:
    if sys.platform != "win32":
        raise ProtectError("DPAPI is only available on Windows")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    source = _Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = _Blob()
    call = getattr(crypt32, function_name)
    if not call(ctypes.byref(source), None, None, None, None, _NO_PROMPT, ctypes.byref(result)):
        raise ProtectError(f"{function_name} failed (Windows error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(result.pbData)
