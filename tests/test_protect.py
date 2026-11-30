import sys

import pytest

from spy.protect import ProtectError, protect, unprotect

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="DPAPI needs Windows")
PLAIN = b"dummy evidence " * 100


@windows_only
def test_round_trip_leaves_no_readable_plaintext():
    blob = protect(PLAIN)
    assert b"dummy evidence" not in blob
    assert unprotect(blob) == PLAIN


@windows_only
@pytest.mark.parametrize("damage", [
    lambda blob: blob[: len(blob) // 2],
    lambda blob: blob[:-40] + bytes([blob[-40] ^ 1]) + blob[-39:],
    lambda blob: b"",
    lambda blob: b"not encrypted at all",
], ids=["truncated", "one-bit-changed", "empty", "garbage"])
def test_damaged_data_is_refused(damage):
    with pytest.raises(ProtectError):
        unprotect(damage(protect(PLAIN)))


def test_no_dpapi_means_an_error_not_plaintext(monkeypatch):
    monkeypatch.undo()  # drop the stand-in used off Windows
    monkeypatch.setattr(sys, "platform", "linux")
    from spy import protect as module

    with pytest.raises(ProtectError):
        module.protect(PLAIN)
