import ssl
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from spy.capture import AlertDetails
from spy.config import EmailConfig
from spy.notifier import build_message, send_alert, send_test_email


def make_details() -> AlertDetails:
    return AlertDetails(
        timestamp="2026-08-25 12:00:00",
        hostname="ANDREI-LAPTOP",
        public_ip="1.2.3.4",
        location="Bucharest, Romania",
    )


def make_email_cfg() -> EmailConfig:
    return EmailConfig(sender="a@gmail.com", app_password="secret", recipient="andrei.ivan1208@gmail.com")


def test_build_message_no_screenshot():
    msg = build_message(make_email_cfg(), make_details(), None)
    assert msg["To"] == "andrei.ivan1208@gmail.com"
    assert msg["From"] == "a@gmail.com"
    assert "ANDREI-LAPTOP" in msg["Subject"]
    body = msg.get_content()
    assert "1.2.3.4" in body
    assert "Bucharest, Romania" in body
    assert list(msg.iter_attachments()) == []


def test_build_message_with_screenshot(tmp_path):
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"\x89PNG\r\n\x1a\nfakepngdata")

    msg = build_message(make_email_cfg(), make_details(), shot)
    attachments = list(msg.iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_filename() == "shot.png"
    assert attachments[0].get_content_type() == "image/png"


def test_build_message_missing_screenshot_file_not_attached(tmp_path):
    missing = tmp_path / "does_not_exist.png"
    msg = build_message(make_email_cfg(), make_details(), missing)
    assert list(msg.iter_attachments()) == []


@patch("spy.notifier.smtplib.SMTP")
def test_send_alert_uses_gmail_smtp_with_starttls_and_login(mock_smtp_cls):
    mock_smtp = MagicMock()
    mock_smtp_cls.return_value.__enter__.return_value = mock_smtp

    send_alert(make_email_cfg(), make_details(), None)

    mock_smtp_cls.assert_called_once_with("smtp.gmail.com", 587, timeout=15)
    mock_smtp.starttls.assert_called_once()
    mock_smtp.login.assert_called_once_with("a@gmail.com", "secret")
    mock_smtp.send_message.assert_called_once()
    sent_msg = mock_smtp.send_message.call_args[0][0]
    assert sent_msg["To"] == "andrei.ivan1208@gmail.com"


@patch("spy.notifier.smtplib.SMTP")
def test_send_test_email(mock_smtp_cls):
    mock_smtp = MagicMock()
    mock_smtp_cls.return_value.__enter__.return_value = mock_smtp

    send_test_email(make_email_cfg())

    mock_smtp.login.assert_called_once_with("a@gmail.com", "secret")
    sent_msg = mock_smtp.send_message.call_args[0][0]
    assert "test" in sent_msg["Subject"].lower()


@pytest.mark.parametrize(
    "send",
    [lambda cfg: send_alert(cfg, make_details(), None), send_test_email],
    ids=["alert", "test-email"],
)
@patch("spy.notifier.smtplib.SMTP")
def test_server_certificate_is_verified_before_login(mock_smtp_cls, send):
    mock_smtp = MagicMock()
    mock_smtp_cls.return_value.__enter__.return_value = mock_smtp

    send(make_email_cfg())

    calls = [name for name, _args, _kwargs in mock_smtp.method_calls]
    assert calls.index("starttls") < calls.index("login")
    context = mock_smtp.starttls.call_args.kwargs["context"]
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
