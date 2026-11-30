import base64
import sys
import tempfile

import pytest

from spy import protect


@pytest.fixture(autouse=True)
def isolated_folders(tmp_path_factory, monkeypatch):
    """No test reads, purges or erases the real spy folder or temp folder."""
    root = tmp_path_factory.mktemp("isolated")
    (root / "temp").mkdir()
    monkeypatch.setenv("APPDATA", str(root / "appdata"))
    monkeypatch.setattr(tempfile, "tempdir", str(root / "temp"))


@pytest.fixture(autouse=True)
def stand_in_encryption(monkeypatch):
    """DPAPI exists only on Windows. Elsewhere a reversible stand-in lets the
    queue tests run; test_protect.py covers the real thing."""
    if sys.platform == "win32":
        return
    monkeypatch.setattr(protect, "protect", lambda data: b"x:" + base64.b64encode(data))

    def unprotect(blob):
        if not blob.startswith(b"x:"):
            raise protect.ProtectError("damaged")
        return base64.b64decode(blob[2:], validate=True)

    monkeypatch.setattr(protect, "unprotect", unprotect)
