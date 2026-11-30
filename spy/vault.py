"""The Gmail App Password, kept encrypted for this Windows account (FR-14).

The file holds a DPAPI blob and nothing else. Another account or another PC
cannot read it; other programs running as the same user can. No error raised
here holds the password.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from spy import protect
from spy.config import app_data_dir

FILE_NAME = "smtp.dpapi"


class VaultError(Exception):
    """The password could not be stored or read back."""


def vault_path() -> Path:
    return app_data_dir() / FILE_NAME


def load() -> str | None:
    """The stored password, or None if none was ever stored."""
    path = vault_path()
    try:
        blob = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise VaultError(f"cannot read {path}: {type(e).__name__}") from e
    try:
        value = protect.unprotect(blob).decode("utf-8")
    except protect.ProtectError as e:
        raise VaultError(f"cannot decrypt {path}: {e}") from e
    except UnicodeDecodeError:  # its message and cause would quote the data
        raise VaultError(f"{path} does not hold text") from None
    if not value:
        raise VaultError(f"{path} is empty")
    return value


def store(value: str) -> Path:
    """Encrypt `value`, replace the file in one step and read it back."""
    path = vault_path()
    try:
        blob = protect.protect(value.encode("utf-8"))
        path.parent.mkdir(parents=True, exist_ok=True)
        replace_file(path, blob)
    except (protect.ProtectError, OSError) as e:
        raise VaultError(f"cannot store in {path}: {e}") from e
    if load() != value:
        raise VaultError(f"{path} did not read back as written")
    return path


def replace_file(path: Path, data: bytes) -> None:
    """A reader sees the old file or the new one, never a part of either."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".spy-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
