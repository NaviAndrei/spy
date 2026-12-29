"""Sends the intrusion alert email over Gmail SMTP (App Password + STARTTLS)."""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from spy.capture import AlertDetails
from spy.config import EmailConfig

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587


def build_message(
    email_cfg: EmailConfig,
    details: AlertDetails,
    screenshot: bytes | None,
    witness: tuple[int, str] | None = None,
) -> EmailMessage:
    """`witness` is the incident's sequence number and hash: the copy in the
    mailbox is what `spy verify --expect` compares the database with."""
    msg = EmailMessage()
    msg["Subject"] = f"⚠ spy: activity detected on {details.hostname}"
    msg["From"] = email_cfg.sender
    msg["To"] = email_cfg.recipient

    body_lines = [
        "spy detected keyboard/mouse activity while armed.",
        "",
        f"Time:      {details.timestamp}",
        f"Hostname:  {details.hostname}",
        f"Public IP: {details.public_ip}",
        f"Location:  {details.location} (approximate, via IP)",
    ]
    if screenshot is None:
        body_lines += ["", "(no screenshot: capture failed, or it could not be kept)"]
    if witness is not None:
        seq, digest = witness
        msg["X-Spy-Seq"] = str(seq)
        msg["X-Spy-Hash"] = digest
        body_lines += [
            "",
            f"Incident:  {seq}",
            f"Hash:      {digest}",
            f"Check with: python -m spy verify --expect {seq} {digest}",
        ]
    msg.set_content("\n".join(body_lines))

    if screenshot is not None:
        msg.add_attachment(
            screenshot, maintype="image", subtype="png", filename="screenshot.png"
        )

    return msg


def send_alert(
    email_cfg: EmailConfig,
    details: AlertDetails,
    screenshot: bytes | None,
    witness: tuple[int, str] | None = None,
) -> None:
    msg = build_message(email_cfg, details, screenshot, witness)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login(email_cfg.sender, email_cfg.app_password)
        smtp.send_message(msg)


def send_test_email(email_cfg: EmailConfig) -> None:
    """Used by `spy test-email` to verify SMTP credentials without waiting
    for a real trigger."""
    msg = EmailMessage()
    msg["Subject"] = "spy: test email"
    msg["From"] = email_cfg.sender
    msg["To"] = email_cfg.recipient
    msg.set_content(
        "This is a test email from spy. If you received this, your Gmail "
        "App Password and SMTP settings are configured correctly."
    )
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login(email_cfg.sender, email_cfg.app_password)
        smtp.send_message(msg)
