"""Load spy's config.toml (or an explicit override path) into a plain dataclass."""
from __future__ import annotations

import copy
import os
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(Exception):
    """Raised when config.toml is missing or malformed."""


# The line from config.example.toml before the password was filled in.
PLACEHOLDER = "xxxx xxxx xxxx xxxx"
ENCRYPTED = "encrypted"
PLAIN_TEXT = "config.toml"
# Kept for v1.1 so that an upgrade does not stop spy at logon. Remove in v2.0.
PLAIN_TEXT_WARNING = (
    "The Gmail App Password is in plain text in config.toml. Run "
    "`python -m spy set-password --from-config`. spy stops reading it from "
    "there in v2.0."
)


@dataclass(frozen=True)
class EmailConfig:
    sender: str
    app_password: str = field(repr=False)  # keep it out of logs and tracebacks
    recipient: str


@dataclass(frozen=True)
class DetectorConfig:
    poll_interval_seconds: float = 0.2


@dataclass(frozen=True)
class AlertConfig:
    cooldown_seconds: float = 60.0
    arm_delay_seconds: float = 10.0
    alert_delay_seconds: float = 10.0


@dataclass(frozen=True)
class LoggingConfig:
    level: str = "INFO"


@dataclass(frozen=True)
class Config:
    email: EmailConfig
    detector: DetectorConfig
    alert: AlertConfig
    path: Path
    logging: LoggingConfig = LoggingConfig()
    password_source: str = ENCRYPTED  # or PLAIN_TEXT
    plaintext_left: bool = False  # config.toml still holds a password


def app_data_dir() -> Path:
    """Directory spy stores its config/state in.

    On Windows this is %APPDATA%\\spy. Elsewhere (used for tests / dev on
    Linux/macOS) it falls back to ~/.config/spy.
    """
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "spy"
    return Path.home() / ".config" / "spy"


def default_config_path() -> Path:
    return app_data_dir() / "config.toml"


def find_config(path: Path | None = None) -> Path:
    """`path` if given, else the first of the places spy looks."""
    candidates: list[Path] = []
    if path is not None:
        candidates.append(path)
    else:
        candidates.append(default_config_path())
        candidates.append(Path.cwd() / "config.toml")

    found = next((c for c in candidates if c.is_file()), None)
    if found is None:
        tried = ", ".join(str(c) for c in candidates)
        raise ConfigError(
            f"No config.toml found. Tried: {tried}\n"
            "Copy config.example.toml to one of those locations and fill it in."
        )
    return found


def _read(path: Path) -> tuple[bytes, dict]:
    try:
        data = path.read_bytes()
        return data, tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError:  # its message and cause would quote the file
        raise ConfigError(f"Could not parse {path}: it is not UTF-8") from None
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ConfigError(f"Could not parse {path}: {e}") from e


def _plaintext(raw: dict) -> str:
    """The password written in config.toml, or "" if there is none."""
    value = str(raw.get("email", {}).get("app_password", "")).strip()
    return "" if value == PLACEHOLDER else value


def plaintext_password(path: Path) -> str:
    return _plaintext(_read(path)[1])


_TABLE = re.compile(r"^\s*\[")
_EMAIL_TABLE = re.compile(r"^\s*\[\s*email\s*\]\s*(#.*)?$")
_PASSWORD_KEY = re.compile(r"""^\s*(app_password|"app_password"|'app_password')\s*=""")
_REMOVED_NOTE = "# app_password is stored encrypted: see `python -m spy set-password`"


def remove_plaintext_password(path: Path) -> bool:
    """Replace the password line of [email] with a comment, keeping every other
    byte. False, with the file untouched, if that cannot be done safely. No
    backup is made: it would be another plain-text copy."""
    from spy.vault import replace_file

    data, raw = _read(path)
    lines = data.decode("utf-8").splitlines(keepends=True)
    inside = False
    matches = []
    for index, line in enumerate(lines):
        if _TABLE.match(line):
            inside = bool(_EMAIL_TABLE.match(line.rstrip("\r\n")))
        elif inside and _PASSWORD_KEY.match(line):
            matches.append(index)
    if len(matches) != 1:
        return False
    line = lines[matches[0]]
    lines[matches[0]] = _REMOVED_NOTE + line[len(line.rstrip("\r\n")) :]
    text = "".join(lines)

    expected = copy.deepcopy(raw)
    expected["email"].pop("app_password", None)
    try:
        if tomllib.loads(text) != expected:
            return False
    except tomllib.TOMLDecodeError:
        return False  # for example a value spread over several lines
    replace_file(path, text.encode("utf-8"))
    return True


def password_status(path: Path | None = None) -> str:
    """One line for `status`. Never the value."""
    from spy import vault

    try:
        left = bool(plaintext_password(find_config(path)))
    except ConfigError:
        left = False
    fix = "run set-password --from-config"
    try:
        stored = vault.load()
    except vault.VaultError:
        return "unreadable (run set-password)"
    if stored is None:
        return f"PLAIN TEXT in config.toml ({fix})" if left else "NOT set (run set-password)"
    if left:
        return f"encrypted, but a PLAIN TEXT copy is still in config.toml ({fix})"
    return "encrypted"


def load_config(path: Path | None = None) -> Config:
    """Load and validate config.toml from `path` (or the default location).

    Also accepts a config.toml sitting next to the repo (cwd) as a fallback,
    which is convenient for local testing before installing to %APPDATA%.

    The password comes from the encrypted store. Only if nothing was ever
    stored is it taken from config.toml; a store that cannot be read is an
    error, not a reason to fall back.
    """
    from spy import vault  # vault imports this module

    found = find_config(path)
    raw = _read(found)[1]

    email_raw = raw.get("email", {})
    sender = email_raw.get("sender", "").strip()
    recipient = email_raw.get("recipient", "").strip() or sender

    if not sender or "@" not in sender:
        raise ConfigError(f"config.toml: [email].sender is missing/invalid in {found}")
    plaintext = _plaintext(raw)
    try:
        stored = vault.load()
    except vault.VaultError as e:
        raise ConfigError(
            f"The stored App Password cannot be used: {e}. Run `python -m spy set-password`."
        ) from e
    app_password = stored or plaintext
    if not app_password:
        raise ConfigError(
            f"No Gmail App Password is set (config: {found}). Run `python -m spy set-password`."
        )

    detector_raw = raw.get("detector", {})
    alert_raw = raw.get("alert", {})

    level = str(raw.get("logging", {}).get("level", "INFO")).upper()
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR"):
        raise ConfigError(
            f"config.toml: [logging].level must be DEBUG, INFO, WARNING or ERROR in {found}"
        )

    arm_delay = float(alert_raw.get("arm_delay_seconds", 10.0))
    alert_delay = float(alert_raw.get("alert_delay_seconds", 10.0))
    if arm_delay < 0 or alert_delay < 0:
        raise ConfigError(f"config.toml: [alert] delays cannot be negative in {found}")

    return Config(
        email=EmailConfig(sender=sender, app_password=app_password, recipient=recipient),
        detector=DetectorConfig(
            poll_interval_seconds=float(detector_raw.get("poll_interval_seconds", 0.2))
        ),
        alert=AlertConfig(
            cooldown_seconds=float(alert_raw.get("cooldown_seconds", 60.0)),
            arm_delay_seconds=arm_delay,
            alert_delay_seconds=alert_delay,
        ),
        path=found,
        logging=LoggingConfig(level=level),
        password_source=ENCRYPTED if stored else PLAIN_TEXT,
        plaintext_left=bool(plaintext),
    )


if sys.version_info < (3, 11):  # pragma: no cover
    raise RuntimeError("spy requires Python 3.11+ (uses stdlib tomllib)")
