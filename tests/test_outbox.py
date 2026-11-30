"""Encryption at rest and retention of the alert queue."""
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path

import pytest

from spy import protect, service
from spy.capture import AlertDetails
from spy.config import DetectorConfig
from spy.outbox import (
    RECORD_RETENTION_SECONDS,
    SCREENSHOT_RETENTION_SECONDS,
    Outbox,
    UnreadableAlert,
)
from spy.state import StateStore

DETAILS = AlertDetails("2026-11-29 12:00:00", "SECRET-HOST", "203.0.113.7", "Cityname, RO")
SHOT = b"\x89PNG screen content"
PLAINTEXT = [b"SECRET-HOST", b"203.0.113.7", b"Cityname", b"screen content"]
DAY = 86400.0


@pytest.fixture
def outbox(tmp_path):
    return Outbox(tmp_path / "pending")


def names(outbox):
    return sorted(p.name for p in outbox.directory.iterdir())


def on_disk(folder):
    return b"".join(p.read_bytes() for p in Path(folder).rglob("*") if p.is_file())


def age_file(path, seconds, now):
    os.utime(path, (now - seconds, now - seconds))


def test_nothing_readable_on_disk_and_it_survives_a_restart(outbox):
    alert = outbox.add(DETAILS, SHOT, now=1.0, not_before=1.0)

    stored = on_disk(outbox.directory)
    assert [text for text in PLAINTEXT if text in stored] == []
    assert on_disk(tempfile.gettempdir()) == b""

    restarted = Outbox(outbox.directory)
    [loaded] = restarted.pending()
    assert restarted.details(loaded) == DETAILS
    assert restarted.screenshot(alert.alert_id) == SHOT


def test_listing_the_queue_does_not_decrypt(outbox, monkeypatch):
    outbox.add(DETAILS, SHOT, now=1.0, not_before=1.0)
    monkeypatch.setattr(protect, "unprotect", lambda _blob: pytest.fail("decrypted"))
    assert outbox.next_due(2.0) is not None


def test_damaged_screenshot_is_deleted_and_details_still_send(outbox):
    alert = outbox.add(DETAILS, SHOT, now=1.0, not_before=1.0)
    (outbox.directory / f"{alert.alert_id}.shot").write_bytes(b"damaged")

    assert outbox.screenshot(alert.alert_id) is None
    assert outbox.details(alert) == DETAILS
    assert names(outbox) == [f"{alert.alert_id}.json"]


@pytest.mark.parametrize("protected", ["not base64 !!", "ZGFtYWdlZA=="])
def test_undecryptable_details_are_set_aside_not_sent(outbox, monkeypatch, protected):
    alert = outbox.add(DETAILS, SHOT, now=1000.0, not_before=1000.0)
    entry = outbox.directory / f"{alert.alert_id}.json"
    data = json.loads(entry.read_text())
    entry.write_text(json.dumps(data | {"protected": protected}))
    [loaded] = outbox.pending()
    with pytest.raises(UnreadableAlert):
        outbox.details(loaded)

    monkeypatch.setattr(service, "send_alert", lambda *a: pytest.fail("sent"))
    cfg = type("Cfg", (), {"email": None, "detector": DetectorConfig()})()
    state = StateStore(outbox.directory.parent / "state.json")
    service.Watcher(None, state, cfg, outbox).step(1001.0)

    assert names(outbox) == [f"{alert.alert_id}.bad"]


@pytest.mark.parametrize("content", ["{", "[]", "5", '{"created_ts": "x"}'])
def test_any_malformed_entry_is_set_aside(outbox, content):
    outbox.directory.mkdir(parents=True)
    (outbox.directory / "zz.json").write_text(content)

    assert outbox.pending() == []
    assert names(outbox) == ["zz.bad"]


def test_encryption_failure_writes_nothing_but_keeps_the_alert(outbox, monkeypatch):
    def refuse(_data):
        raise protect.ProtectError("unavailable")

    monkeypatch.setattr(protect, "protect", refuse)
    alert = outbox.add(DETAILS, SHOT, now=1.0, not_before=1.0)

    assert not outbox.directory.exists()
    assert outbox.count() == 1
    [due] = outbox.pending()
    assert (outbox.details(due), outbox.screenshot(alert.alert_id)) == (DETAILS, SHOT)

    outbox.retry_later(due, now=2.0)
    assert not outbox.directory.exists()
    outbox.remove(alert.alert_id)
    assert outbox.pending() == []


def write_plaintext_entry(outbox, created):
    """What versions before encryption wrote."""
    outbox.directory.mkdir(parents=True, exist_ok=True)
    (outbox.directory / "old1.json").write_text(json.dumps({
        "alert_id": "old1", "details": asdict(DETAILS), "created_ts": created,
        "next_attempt_ts": created, "attempts": 2,
    }))
    (outbox.directory / "old1.png").write_bytes(SHOT)


def test_plaintext_entry_from_an_earlier_version_is_encrypted(outbox):
    write_plaintext_entry(outbox, 5.0)

    [alert] = outbox.pending()

    assert (alert.alert_id, alert.attempts, alert.created_ts) == ("old1", 2, 5.0)
    assert names(outbox) == ["old1.json", "old1.shot"]
    stored = on_disk(outbox.directory)
    assert [text for text in PLAINTEXT if text in stored] == []
    assert (outbox.details(alert), outbox.screenshot("old1")) == (DETAILS, SHOT)


def test_plaintext_entry_is_not_left_behind_if_encryption_fails(outbox, monkeypatch):
    def refuse(_data):
        raise protect.ProtectError("unavailable")

    write_plaintext_entry(outbox, 5.0)
    monkeypatch.setattr(protect, "protect", refuse)

    [alert] = outbox.pending()

    assert names(outbox) == []
    assert outbox.details(alert) == DETAILS


def test_retry_does_not_bring_back_an_erased_entry(outbox):
    alert = outbox.add(DETAILS, None, now=1.0, not_before=1.0)
    (outbox.directory / f"{alert.alert_id}.json").unlink()

    outbox.retry_later(alert, now=2.0)

    assert names(outbox) == []


def test_screenshot_expires_after_7_days_and_the_entry_after_30(outbox):
    assert (SCREENSHOT_RETENTION_SECONDS, RECORD_RETENTION_SECONDS) == (7 * DAY, 30 * DAY)
    created = 1000.0
    alert = outbox.add(DETAILS, SHOT, now=created, not_before=created)
    both = [f"{alert.alert_id}.json", f"{alert.alert_id}.shot"]

    outbox.purge(created + 7 * DAY - 1)
    assert names(outbox) == both
    outbox.purge(created + 7 * DAY)
    assert names(outbox) == both[:1]
    assert outbox.details(alert) == DETAILS
    outbox.purge(created + 30 * DAY - 1)
    assert names(outbox) == both[:1]
    outbox.purge(created + 30 * DAY)
    assert names(outbox) == []


def test_alert_held_in_memory_expires_too(outbox, monkeypatch):
    def refuse(_data):
        raise protect.ProtectError("unavailable")

    monkeypatch.setattr(protect, "protect", refuse)
    alert = outbox.add(DETAILS, SHOT, now=0.0, not_before=0.0)

    outbox.purge(7 * DAY)
    assert outbox.screenshot(alert.alert_id) is None
    outbox.purge(30 * DAY)
    assert outbox.pending() == []


@pytest.mark.parametrize("name, days", [
    ("x.bad", 30), ("x.shot", 7), ("x.png", 7), ("x.tmp", 7),
])
def test_leftover_files_expire(outbox, name, days):
    now = 100 * DAY
    outbox.directory.mkdir(parents=True)
    path = outbox.directory / name
    path.write_bytes(b"data")

    age_file(path, days * DAY - 60, now)
    outbox.purge(now)
    assert path.exists()
    age_file(path, days * DAY, now)
    outbox.purge(now)
    assert not path.exists()


def test_only_old_spy_screenshots_are_purged_from_temp(outbox):
    now = 100 * DAY
    temp = Path(tempfile.gettempdir())
    old, recent, other = temp / "spy-alert-a.png", temp / "spy-alert-b.png", temp / "other.png"
    for path in (old, recent, other):
        path.write_bytes(b"data")
    age_file(old, 8 * DAY, now)
    age_file(recent, DAY, now)
    age_file(other, 99 * DAY, now)

    outbox.purge(now)

    assert [p.exists() for p in (old, recent, other)] == [False, True, True]


def test_a_file_that_cannot_be_deleted_does_not_stop_the_purge(outbox, monkeypatch):
    first = outbox.add(DETAILS, SHOT, now=0.0, not_before=0.0)
    second = outbox.add(DETAILS, SHOT, now=1.0, not_before=1.0)
    real_unlink = Path.unlink

    def locked(path, *args, **kwargs):
        if path.name == f"{first.alert_id}.shot":
            raise PermissionError("in use")
        real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", locked)
    outbox.purge(8 * DAY)

    assert not (outbox.directory / f"{second.alert_id}.shot").exists()


def test_watcher_purges_before_sending_and_not_on_every_poll(outbox, monkeypatch):
    sent = []
    monkeypatch.setattr(service, "send_alert", lambda _c, _d, shot: sent.append(shot))
    outbox.add(DETAILS, SHOT, now=0.0, not_before=0.0)
    cfg = type("Cfg", (), {"email": None})()
    store = StateStore(outbox.directory.parent / "state.json")
    watcher = service.Watcher(None, store, cfg, outbox)

    watcher.step(8 * DAY)  # disarmed, as after a restart

    assert sent == [None]
    purges = []
    monkeypatch.setattr(outbox, "purge", purges.append)
    for offset in (1, 30, 59, 60, 61):
        watcher.step(8 * DAY + offset)
    assert purges == [8 * DAY + 60]
