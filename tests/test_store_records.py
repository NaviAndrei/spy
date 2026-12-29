"""Event, incident, evidence and delivery records (issue 2): encryption at rest,
plaintext digests, the incident lifecycle and what happens when something fails."""

import base64
import dataclasses
import hashlib
import json
import logging
import os
import sys
import traceback

import pytest

from spy import protect
from spy.store import (
    INCIDENT_STATUSES,
    NotFoundError,
    Store,
    StoreError,
    TransitionError,
    UnreadableRecordError,
)

MARKER = "PLAINTEXT-MARKER-7f3a"
DETAILS = {"host": MARKER, "ip": "203.0.113.9", "n": 3, "list": [1, None, "\u0103"]}
IMAGE = b"\x89PNG " + MARKER.encode() * 50
ATTRS = {"device": MARKER}


class FakeProtector:
    """Reversible and unreadable, so these tests run without DPAPI. It can be
    told to fail, with a message that quotes the data, as a careless one might."""

    def __init__(self):
        self.fail_protect = False

    def protect(self, data):
        if self.fail_protect:
            raise protect.ProtectError(f"could not encrypt {data!r}")
        return b"enc:" + bytes(b ^ 0x5A for b in data)

    def unprotect(self, blob):
        if not blob.startswith(b"enc:"):
            raise protect.ProtectError(f"damaged {blob!r}")
        return bytes(b ^ 0x5A for b in blob[4:])


@pytest.fixture
def protector():
    return FakeProtector()


@pytest.fixture
def store(tmp_path, protector):
    s = Store(tmp_path / "spy.db", protector=protector)
    yield s
    s.close()


def new_incident(store, **kwargs):
    return store.create_incident("rule.unlock", "high", DETAILS, **kwargs)


def files_under(folder):
    return [p for p in folder.rglob("*") if p.is_file()]


def assert_no_plaintext(folder):
    for path in files_under(folder):
        data = path.read_bytes()
        assert MARKER.encode() not in data, path.name
        assert base64.b64encode(MARKER.encode()) not in data, path.name


def sql(store, statement, parameters=()):
    return store._connection().execute(statement, parameters).fetchall()


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


# Encryption at rest and round trips


def test_nothing_is_readable_on_disk_and_it_reads_back_exactly(tmp_path, protector):
    path = tmp_path / "spy.db"
    s = Store(path, protector=protector)
    event = s.create_event(1.5, "device", "device.arrival", ATTRS)
    incident = new_incident(s, event_ids=[event.id])
    evidence = s.add_evidence(incident.seq, IMAGE)
    assert_no_plaintext(tmp_path)  # including the write-ahead log
    s.close()
    assert_no_plaintext(tmp_path)

    with Store(path, protector=protector) as again:
        assert again.get_event(event.id) == event
        read = again.get_incident(incident.seq)
        assert read.details == DETAILS
        assert again.read_evidence(evidence.id) == IMAGE
        assert again.list_evidence(incident.seq) == (evidence,)
        assert again.incident_events(incident.seq).records == (event,)


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI needs Windows")
def test_real_dpapi_is_the_default_and_round_trips(tmp_path):
    path = tmp_path / "spy.db"
    with Store(path) as s:
        event = s.create_event(1.0, "device", "device.arrival", ATTRS)
        incident = new_incident(s, event_ids=[event.id])
        evidence = s.add_evidence(incident.seq, IMAGE)
    assert_no_plaintext(tmp_path)
    with Store(path) as again:
        assert again.get_event(event.id).attrs == ATTRS
        assert again.get_incident(incident.seq).details == DETAILS
        assert again.read_evidence(evidence.id) == IMAGE


def test_digests_are_of_the_plaintext(store):
    first = store.create_event(1.0, "input", "input.first", ATTRS)
    second = store.create_event(2.0, "session", "session.unlock", {})
    incident = new_incident(store, event_ids=[first.id])
    assert incident.details == DETAILS
    assert incident.details_sha256 == hashlib.sha256(canonical(DETAILS)).hexdigest()
    assert incident.evidence_sha256 is None
    store.link_events(incident.seq, [second.id, first.id])  # a repeat is harmless
    expected = [
        {"ts": e.ts, "sensor": e.sensor, "type": e.type, "attrs": e.attrs}
        for e in (first, second)
    ]
    updated = store.get_incident(incident.seq)
    assert updated.events_sha256 == hashlib.sha256(canonical(expected)).hexdigest()
    assert updated.events_sha256 != incident.events_sha256
    evidence = store.add_evidence(incident.seq, IMAGE, expires_ts=99.0)
    digest = hashlib.sha256(IMAGE).hexdigest()
    assert evidence.sha256 == digest
    assert store.get_incident(incident.seq).evidence_sha256 == digest


def test_an_incident_with_no_events_has_the_digest_of_an_empty_list(store):
    assert new_incident(store).events_sha256 == hashlib.sha256(b"[]").hexdigest()


def test_untrusted_text_with_a_lone_surrogate_is_kept(store):
    event = store.create_event(1.0, "device", "device.arrival", {"name": "a\ud800"})
    incident = new_incident(store, event_ids=[event.id])
    assert store.get_event(event.id).attrs == {"name": "a\ud800"}
    assert incident.events_sha256


# Input that is refused


@pytest.mark.parametrize(
    "details",
    [
        {"a": object()},
        {"a": (MARKER,)},
        {1: MARKER},
        {"a": float("nan"), "b": MARKER},
    ],
    ids=["object", "tuple", "number-key", "nan"],
)
def test_details_that_would_not_read_back_exactly_are_refused(store, details):
    with pytest.raises(StoreError, match="plain JSON") as caught:
        store.create_incident("r", "high", details)
    assert MARKER not in "".join(traceback.format_exception(caught.value))
    assert store.list_incidents().records == ()


def test_bad_values_are_refused_and_nothing_is_stored(store):
    with pytest.raises(StoreError):
        store.create_event(1.0, "device", "t", {"a": 1})
    with pytest.raises(StoreError):
        store.create_event(1.0, "nosuch", "t", {})
    with pytest.raises(StoreError):
        new_incident(store, created_ts=1.5)
    with pytest.raises(StoreError):
        new_incident(store, event_ids=[999])
    assert store.list_events().records == ()
    assert store.list_incidents().records == ()


def test_missing_records_are_reported(store):
    for call in (
        lambda: store.get_event(9),
        lambda: store.get_incident(9),
        lambda: store.read_evidence(9),
        lambda: store.get_delivery(9),
        lambda: store.set_incident_status(9, "held"),
        lambda: store.link_events(9, []),
    ):
        with pytest.raises(NotFoundError):
            call()


# Lifecycle

ALLOWED = {
    ("capturing", "held"),
    ("capturing", "cancelled"),
    ("held", "cancelled"),
    ("held", "queued"),
    ("queued", "queued"),
    ("queued", "sent"),
    ("queued", "expired"),
}


@pytest.mark.parametrize("target", (*INCIDENT_STATUSES, "bogus"))
@pytest.mark.parametrize("start", INCIDENT_STATUSES)
def test_only_the_lifecycle_transitions_are_accepted(store, start, target):
    seq = new_incident(store).seq
    sql(store, "UPDATE incident SET status = ? WHERE seq = ?", (start, seq))
    if (start, target) in ALLOWED:
        store.set_incident_status(seq, target)
        assert store.get_incident(seq).status == target
    else:
        with pytest.raises(TransitionError):
            store.set_incident_status(seq, target)
        assert store.get_incident(seq).status == start


def test_a_sent_incident_cannot_be_held(store):
    seq = new_incident(store).seq
    for status in ("held", "queued", "sent"):
        store.set_incident_status(seq, status)
    with pytest.raises(TransitionError, match="from sent to held"):
        store.set_incident_status(seq, "held")


def test_events_and_screenshots_are_fixed_after_capturing(store, tmp_path):
    event = store.create_event(1.0, "input", "input.first", {})
    seq = new_incident(store).seq
    store.set_incident_status(seq, "held")
    with pytest.raises(TransitionError):
        store.link_events(seq, [event.id])
    with pytest.raises(TransitionError):
        store.add_evidence(seq, IMAGE)
    assert files_under(store.evidence_dir) == []
    assert store.list_evidence(seq) == ()


# Deliveries


def test_a_hundred_unsent_incidents_are_still_due_after_reopening(tmp_path, protector):
    path = tmp_path / "spy.db"
    s = Store(path, protector=protector)
    seqs = []
    for _ in range(100):
        seq = new_incident(s).seq
        s.set_incident_status(seq, "held")
        s.set_incident_status(seq, "queued")
        s.create_delivery(seq, next_attempt_ts=10.0)
        seqs.append(seq)
    s.close()
    with Store(path, protector=protector) as again:
        assert [d.incident_seq for d in again.due_deliveries(10.0)] == seqs
        assert [i.seq for i in again.list_incidents("queued").records] == seqs


def test_due_and_unsent_deliveries_and_the_daily_summary(store):
    summary = store.create_delivery(None)
    later = store.create_delivery(new_incident(store).seq, next_attempt_ts=500.0)
    assert summary.incident_seq is None
    assert store.due_deliveries(100.0) == (summary,)
    assert store.unsent_deliveries() == (summary, later)

    retry = dataclasses.replace(
        summary, attempts=1, next_attempt_ts=200.0, last_error="timeout"
    )
    store.update_delivery(retry)
    assert store.get_delivery(summary.id) == retry
    assert store.due_deliveries(100.0) == ()

    sent = dataclasses.replace(retry, state="sent", sent_ts=201.0)
    store.update_delivery(sent)
    assert store.unsent_deliveries() == (later,)
    with pytest.raises(TransitionError):
        store.update_delivery(retry)
    assert store.get_delivery(summary.id) == sent


def test_bad_delivery_changes_are_refused(store):
    delivery = store.create_delivery(None)
    with pytest.raises(TransitionError):
        store.update_delivery(dataclasses.replace(delivery, state="bogus"))
    with pytest.raises(NotFoundError):
        store.update_delivery(dataclasses.replace(delivery, id=999))
    with pytest.raises(StoreError):
        store.create_delivery(999)


# Encryption failures


def test_encryption_failure_keeps_the_records_and_writes_no_plaintext(
    store, protector, tmp_path, caplog
):
    protector.fail_protect = True
    with caplog.at_level(logging.DEBUG):
        event = store.create_event(1.0, "device", "device.arrival", ATTRS)
        incident = new_incident(store, event_ids=[event.id])
        assert store.add_evidence(incident.seq, IMAGE) is None
    assert event.attrs is None and incident.details is None
    assert incident.details_sha256 == hashlib.sha256(canonical(DETAILS)).hexdigest()
    assert incident.events_sha256 is None
    assert store.list_incidents().records == (store.get_incident(incident.seq),)
    assert store.get_event(event.id) == event
    assert store.list_evidence(incident.seq) == ()
    assert files_under(tmp_path / "evidence") == []
    assert_no_plaintext(tmp_path)
    assert [r.levelno for r in caplog.records].count(logging.ERROR) >= 3
    assert MARKER not in caplog.text


# Undecryptable rows


def test_undecryptable_rows_are_skipped_and_reported(store, caplog):
    events = [store.create_event(i, "device", "t", ATTRS) for i in range(3)]
    incidents = [new_incident(store) for _ in range(4)]
    junk = base64.b64encode(MARKER.encode()).decode()
    not_a_mapping = base64.b64encode(store._protector.protect(b"[1]")).decode()
    not_json = base64.b64encode(store._protector.protect(MARKER.encode())).decode()
    sql(store, "UPDATE event SET attrs_json = ? WHERE id = ?", (junk, events[1].id))
    for incident, blob in zip(incidents[1:], (junk, not_a_mapping, not_json)):
        sql(
            store,
            "UPDATE incident SET details_json = ? WHERE seq = ?",
            (blob, incident.seq),
        )
    with caplog.at_level(logging.DEBUG):
        listed_events = store.list_events()
        listed = store.list_incidents()
        with pytest.raises(UnreadableRecordError) as caught:
            store.get_incident(incidents[1].seq)
    assert listed_events.records == (events[0], events[2])
    assert listed_events.unreadable == (events[1].id,)
    assert [i.seq for i in listed.records] == [incidents[0].seq]
    assert listed.unreadable == tuple(i.seq for i in incidents[1:])
    assert f"incident {incidents[1].seq}" in caplog.text
    shown = caplog.text + "".join(traceback.format_exception(caught.value))
    assert MARKER not in shown and junk not in shown
    # It can still move along its lifecycle.
    store.set_incident_status(incidents[1].seq, "held")


def test_linking_an_unreadable_event_leaves_no_events_digest(store, caplog):
    event = store.create_event(1.0, "device", "t", ATTRS)
    sql(store, "UPDATE event SET attrs_json = 'junk!'")
    incident = new_incident(store, event_ids=[event.id])
    assert incident.events_sha256 is None
    assert store.incident_events(incident.seq).unreadable == (event.id,)


@pytest.mark.parametrize("damage", ["garbage", "missing", "outside"])
def test_unreadable_evidence_does_not_stop_the_others(store, tmp_path, caplog, damage):
    bad = store.add_evidence(new_incident(store).seq, IMAGE)
    good = store.add_evidence(new_incident(store).seq, IMAGE)
    target = store.evidence_dir / bad.path
    if damage == "garbage":
        target.write_bytes(MARKER.encode())
    elif damage == "missing":
        target.unlink()
    else:
        outside = tmp_path / "outside.shot"
        outside.write_bytes(store._protector.protect(b"not evidence"))
        sql(store, "UPDATE evidence SET path = ? WHERE id = ?", (str(outside), bad.id))
    with pytest.raises(UnreadableRecordError) as caught:
        store.read_evidence(bad.id)
    assert store.read_evidence(good.id) == IMAGE
    assert f"evidence {bad.id}" in caplog.text
    assert MARKER not in caplog.text + "".join(traceback.format_exception(caught.value))


# Failed screenshot writes


def assert_no_evidence_left(store, seq):
    assert files_under(store.evidence_dir) == []
    assert store.list_evidence(seq) == ()
    assert store.get_incident(seq).evidence_sha256 is None


@pytest.mark.parametrize("step", ["fsync", "replace"])
def test_a_failed_file_write_leaves_no_file_and_no_row(store, monkeypatch, step):
    seq = new_incident(store).seq

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(os, step, fail)
    with pytest.raises(StoreError, match="not saved") as caught:
        store.add_evidence(seq, IMAGE)
    assert MARKER not in "".join(traceback.format_exception(caught.value))
    assert_no_evidence_left(store, seq)


def test_a_failed_database_write_leaves_no_file_and_no_row(store):
    seq = new_incident(store).seq
    sql(
        store,
        "CREATE TRIGGER fail BEFORE UPDATE OF evidence_sha256 ON incident "
        "BEGIN SELECT RAISE(ABORT, 'no'); END",
    )
    with pytest.raises(StoreError, match="not saved"):
        store.add_evidence(seq, IMAGE)
    assert_no_evidence_left(store, seq)


def test_an_unusable_evidence_folder_stores_no_row(tmp_path, protector):
    blocker = tmp_path / "blocker"
    blocker.write_bytes(b"")
    with Store(tmp_path / "spy.db", protector=protector, evidence_dir=blocker) as s:
        seq = new_incident(s).seq
        with pytest.raises(StoreError, match="not saved"):
            s.add_evidence(seq, IMAGE)
        assert s.list_evidence(seq) == ()


def test_a_second_screenshot_or_an_unknown_incident_leaves_no_file(store):
    seq = new_incident(store).seq
    first = store.add_evidence(seq, IMAGE)
    with pytest.raises(StoreError, match="already"):
        store.add_evidence(seq, b"other")
    with pytest.raises(NotFoundError):
        store.add_evidence(999, IMAGE)
    assert [p.name for p in files_under(store.evidence_dir)] == [first.path]


def test_a_file_that_cannot_be_cleaned_up_is_logged(store, monkeypatch, caplog):
    from pathlib import Path

    def fail(*args, **kwargs):
        raise OSError("locked")

    monkeypatch.setattr(os, "replace", fail)
    monkeypatch.setattr(Path, "unlink", fail)
    with pytest.raises(StoreError):
        store.add_evidence(new_incident(store).seq, IMAGE)
    assert "Could not delete" in caplog.text


# Sealing, release and cancel (issue 17)


def chain_head(store):
    meta = dict(sql(store, "SELECT key, value FROM meta"))
    return int(meta["chain_head_seq"]), meta["chain_head_hash"]


def test_sealing_chains_the_incident_and_moves_the_head(store):
    seq = new_incident(store).seq

    assert store.seal_incident(seq) is True

    incident = store.get_incident(seq)
    assert (incident.status, incident.prev_hash) == ("held", "")
    assert chain_head(store) == (seq, incident.hash)
    assert store.seal_incident(seq) is False
    assert store.get_incident(seq) == incident


def test_sealing_a_later_incident_seals_the_earlier_one_first(store):
    first, second = new_incident(store).seq, new_incident(store).seq

    store.seal_incident(second)

    one, two = store.get_incident(first), store.get_incident(second)
    assert (one.status, two.status) == ("held", "held")
    assert two.prev_hash == one.hash
    assert chain_head(store) == (second, two.hash)


def test_sealing_with_new_details_replaces_them_and_their_digest(store):
    incident = new_incident(store)

    store.seal_incident(incident.seq, {"location": MARKER})

    sealed = store.get_incident(incident.seq)
    assert sealed.details == {"location": MARKER}
    assert sealed.details_sha256 != incident.details_sha256


def test_details_that_cannot_be_encrypted_leave_the_old_ones(store, protector):
    incident = new_incident(store)
    protector.fail_protect = True

    assert store.seal_incident(incident.seq, {"location": MARKER}) is True

    sealed = store.get_incident(incident.seq)
    assert sealed.details == DETAILS
    assert sealed.details_sha256 == incident.details_sha256


def test_release_and_cancel_keep_to_the_lifecycle(store):
    seq = new_incident(store).seq
    with pytest.raises(TransitionError):
        store.queue_incident(seq)  # not sealed yet
    store.seal_incident(seq)
    store.queue_incident(seq)

    with pytest.raises(TransitionError):
        store.cancel_incident(seq)
    with pytest.raises(TransitionError):
        store.queue_incident(seq)

    assert [d.incident_seq for d in store.unsent_deliveries()] == [seq]
    assert store.pending_incidents() == ()


def test_only_cancelled_screenshots_are_dropped(store):
    kept, dropped = new_incident(store).seq, new_incident(store).seq
    store.add_evidence(kept, IMAGE)
    store.add_evidence(dropped, IMAGE)
    store.cancel_incident(dropped)

    store.drop_cancelled_screenshots()
    store.drop_cancelled_screenshots()  # nothing left to do

    (gone,) = store.list_evidence(dropped)
    (there,) = store.list_evidence(kept)
    assert gone.deleted_ts and gone.sha256
    assert there.deleted_ts is None
    assert [p.name for p in store.evidence_dir.glob("*.shot")] == [there.path]
