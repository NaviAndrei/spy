import pytest

from spy.config import ConfigError, load_config


def write(tmp_path, content: str):
    path = tmp_path / "config.toml"
    path.write_text(content, encoding="utf-8")
    return path


def test_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.toml")


def test_valid_minimal_config(tmp_path):
    path = write(
        tmp_path,
        """
        [email]
        sender = "sender@example.com"
        app_password = "abcd efgh ijkl mnop"
        """,
    )
    cfg = load_config(path)
    assert cfg.email.sender == "sender@example.com"
    assert cfg.email.recipient == "sender@example.com"  # defaults to sender
    assert cfg.detector.poll_interval_seconds == 0.2
    assert cfg.alert.cooldown_seconds == 60.0


def test_explicit_recipient_overrides_sender(tmp_path):
    path = write(
        tmp_path,
        """
        [email]
        sender = "sender@example.com"
        app_password = "abcd efgh ijkl mnop"
        recipient = "user@example.com"
        """,
    )
    cfg = load_config(path)
    assert cfg.email.recipient == "user@example.com"


def test_placeholder_app_password_rejected(tmp_path):
    path = write(
        tmp_path,
        """
        [email]
        sender = "sender@example.com"
        app_password = "xxxx xxxx xxxx xxxx"
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_invalid_sender_rejected(tmp_path):
    path = write(
        tmp_path,
        """
        [email]
        sender = "not-an-email"
        app_password = "abcd efgh ijkl mnop"
        """,
    )
    with pytest.raises(ConfigError):
        load_config(path)


def test_custom_detector_and_alert_settings(tmp_path):
    path = write(
        tmp_path,
        """
        [email]
        sender = "sender@example.com"
        app_password = "abcd efgh ijkl mnop"

        [detector]
        poll_interval_seconds = 0.5

        [alert]
        cooldown_seconds = 120
        """,
    )
    cfg = load_config(path)
    assert cfg.detector.poll_interval_seconds == 0.5
    assert cfg.alert.cooldown_seconds == 120.0


def test_malformed_toml_raises(tmp_path):
    path = write(tmp_path, "this is not [valid toml")
    with pytest.raises(ConfigError):
        load_config(path)
