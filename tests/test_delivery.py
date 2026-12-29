"""Sending from the v2 store (issue 18): one mail per released incident, backoff
that survives a restart, and an audit row for every result."""

import logging
import smtplib
import threading
import time
from pathlib import Path

import pytest

from spy import delivery
from spy.capture import AlertDetails
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.store import Store, StoreError

NOW = 5000.0
IMAGE = b"\x89PNG screenshot"
DETAILS = AlertDetails("2026-12-29 10:00:00", "laptop", "203.0.113.9", "Cluj, RO")


def config(interval=0.01):
    return Config(
        email=EmailConfig(
            sender="a@example.com", app_password="hunter2", recipient="a@example.com"
        ),
        detector=DetectorConfig(poll_interval_seconds=interval),
        alert=AlertConfig(
            cooldown_seconds=60, arm_delay_seconds=0, alert_delay_seconds=0
        ),
        path=Path("config.toml"),
    )


class Mail:
    """Stands in for the SMTP send."""

    def __init__(self):
        self.sent = []
        self.witnesses = []
        self.error: Exception | None = None

    def __call__(self, email_cfg, details, screenshot, witness=None):
        if self.error is not None:
            raise self.error
        self.witnesses.append(witness)
        self.sent.append((details, screenshot))


class Health:
    def __init__(self):
        self.results = []

    def record_send(self, ok):
        self.results.append(ok)


@pytest.fixture
def mail(monkeypatch):
    fake = Mail()
    monkeypatch.setattr(delivery, "send_alert", fake)
    return fake


@pytest.fixture
def db(tmp_path):
    with Store(tmp_path / "spy.db") as store:
        yield store


def queued(db, image=IMAGE, details=DETAILS):
    """A released incident, as the engine leaves one."""
    incident = db.create_incident(
        "input-while-armed", "high", vars(details) if details else {}
    )
    if image is not None:
        db.add_evidence(incident.seq, image)
    db.seal_incident(incident.seq)
    db.queue_incident(incident.seq)
    return incident.seq


def audit(db):
    return (
        db._connection()
        .execute("SELECT ts, detail FROM audit WHERE action = 'delivery' ORDER BY id")
        .fetchall()
    )


def test_a_due_incident_is_mailed_once_and_marked_sent(db, mail):
    seq = queued(db)
    health = Health()
    sender = delivery.Sender(config(), db, health)

    sender.step(NOW)
    sender.step(NOW + 1000)

    assert mail.sent == [(DETAILS, IMAGE)]
    assert db.get_incident(seq).status == "sent"
    (row,) = audit(db)
    assert row == (NOW, f"incident {seq}, attempt 1: sent")
    assert db.unsent_deliveries() == ()
    assert health.results == [True]


def test_failed_sends_follow_the_backoff_up_to_its_limit(db, mail):
    queued(db)
    mail.error = OSError("no network")
    sender = delivery.Sender(config(), db)
    now = NOW
    waits = []
    for attempt in range(1, 8):
        sender.step(now)
        (row,) = db.unsent_deliveries()
        assert row.attempts == attempt
        waits.append(row.next_attempt_ts - now)
        sender.step(row.next_attempt_ts - 1)  # too early: nothing happens
        assert db.unsent_deliveries() == (row,)
        now = row.next_attempt_ts

    assert waits == [30, 60, 120, 240, 480, 600, 600]
    assert len(audit(db)) == 7


def test_what_was_unsent_at_a_restart_is_sent_once_each(tmp_path, mail):
    path = tmp_path / "spy.db"
    with Store(path) as db:
        queued(db)
        queued(db, image=None)
        mail.error = OSError("no network")
        sender = delivery.Sender(config(), db)
        sender.step(NOW)
        sender.step(NOW)

    mail.error = None
    with Store(path) as db:
        sender = delivery.Sender(config(), db)
        sender.step(NOW + 1)  # the backoff was kept: not due yet
        assert mail.sent == []
        for offset in (30, 31, 32):
            sender.step(NOW + offset)

        assert [shot for _, shot in mail.sent] == [IMAGE, None]
        assert [i.status for i in db.list_incidents().records] == ["sent", "sent"]


def test_an_authentication_failure_is_retried_and_leaks_nothing(db, mail, caplog):
    queued(db)
    mail.error = smtplib.SMTPAuthenticationError(
        535, b"hunter2 rejected for a@example.com at 203.0.113.9"
    )
    health = Health()

    with caplog.at_level(logging.DEBUG, logger="spy"):
        delivery.Sender(config(), db, health).step(NOW)

    (row,) = db.unsent_deliveries()
    assert row.last_error == "SMTPAuthenticationError"
    assert health.results == [False]
    written = caplog.text + str([vars(r) for r in caplog.records]) + str(audit(db))
    for secret in ("hunter2", "a@example.com", "203.0.113.9"):
        assert secret not in written


def test_an_unrecorded_result_is_saved_again_without_a_second_mail(
    db, mail, monkeypatch
):
    seq = queued(db)
    real = db.record_delivery_result

    def busy(*_args):
        raise StoreError("The database is busy")

    monkeypatch.setattr(db, "record_delivery_result", busy)
    sender = delivery.Sender(config(), db)
    with pytest.raises(StoreError):
        sender.step(NOW)
    monkeypatch.setattr(db, "record_delivery_result", real)
    sender.step(NOW + 1)

    assert len(mail.sent) == 1
    assert db.get_incident(seq).status == "sent"


def test_an_incident_with_unreadable_content_still_alerts(db, mail):
    queued(db)
    with db._transaction() as conn:
        conn.execute("UPDATE incident SET details_json = 'AAAA'")
    next(db.evidence_dir.glob("*.shot")).write_bytes(b"damaged")

    delivery.Sender(config(), db).step(NOW)

    ((details, shot),) = mail.sent
    assert shot is None
    assert details.location == "unavailable"
    assert details.hostname


def test_nothing_new_is_sent_once_stopping(db, mail):
    queued(db)
    stop = threading.Event()
    stop.set()

    delivery.Sender(config(), db, stop=stop).step(NOW)

    assert mail.sent == []


def test_a_stalled_send_blocks_neither_a_new_incident_nor_a_cancel(db, monkeypatch):
    started, may_end = threading.Event(), threading.Event()

    def stall(*_args):
        started.set()
        assert may_end.wait(10)

    monkeypatch.setattr(delivery, "send_alert", stall)
    queued(db)
    stop = threading.Event()
    delivery.start_delivery(config(), db, None, stop)
    try:
        assert started.wait(5)
        incident = db.create_incident("input-while-armed", "high", vars(DETAILS))
        db.cancel_incident(incident.seq)
        assert db.get_incident(incident.seq).status == "cancelled"
    finally:
        may_end.set()
        deadline = time.monotonic() + 5
        while db.unsent_deliveries() and time.monotonic() < deadline:
            time.sleep(0.01)
        stop.set()
    assert db.unsent_deliveries() == ()


def test_the_mail_is_given_the_stored_number_and_hash(db, mail):
    seq = queued(db)

    delivery.Sender(config(), db).step(NOW)

    assert mail.witnesses == [(seq, db.get_incident(seq).hash)]
