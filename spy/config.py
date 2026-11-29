"""Load spy's config.toml (or an explicit override path) into a plain dataclass."""
from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


class ConfigError(Exception):
    """Raised when config.toml is missing or malformed."""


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


def load_config(path: Path | None = None) -> Config:
    """Load and validate config.toml from `path` (or the default location).

    Also accepts a config.toml sitting next to the repo (cwd) as a fallback,
    which is convenient for local testing before installing to %APPDATA%.
    """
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

    try:
        with found.open("rb") as f:
            raw = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"Could not parse {found}: {e}") from e

    email_raw = raw.get("email", {})
    sender = email_raw.get("sender", "").strip()
    app_password = email_raw.get("app_password", "").strip()
    recipient = email_raw.get("recipient", "").strip() or sender

    if not sender or "@" not in sender:
        raise ConfigError(f"config.toml: [email].sender is missing/invalid in {found}")
    if not app_password or app_password == "xxxx xxxx xxxx xxxx":
        raise ConfigError(f"config.toml: [email].app_password is missing/unset in {found}")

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
    )


if sys.version_info < (3, 11):  # pragma: no cover
    raise RuntimeError("spy requires Python 3.11+ (uses stdlib tomllib)")
