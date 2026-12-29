"""The v2 engine (issue 17): from input while armed to a sealed incident, with
the arming delay, cooldown, send delay, cancel and startup recovery."""

import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from spy import engine, protect
from spy.capture import AlertDetails
from spy.chain import ChainRecord, verify_chain
from spy.config import AlertConfig, Config, DetectorConfig, EmailConfig
from spy.detector import FakeDetector
from spy.events import Event, EventBus
from spy.state import StateStore
from spy.store import Store, StoreError

ARMED_AT = 1000.0
ARM_DELAY = 5
SEND_DELAY = 5
COOLDOWN = 60
INPUT_AT = ARMED_AT + 10
IMAGE = b"\x89PNG screenshot"
DETAILS = AlertDetails("2026-12-16 10:00:00", "laptop", "unavailable", "unavailable")
FOUND = replace(DETAILS, public_ip="203.0.113.9", location="Bucharest, RO")


class Capture:
    """Stands in for the screenshot, the machine's details and the lookup."""

    def __init__(self):
        self.image = IMAGE
        self.shots = 0
        self.lookup_may_end = threading.Event()
        self.lookup_may_end.set()
        self.lookup_started = threading.Event()

    def take_screenshot(self):
        self.shots += 1
        return self.image

    def locate(self, details):
        self.lookup_started.set()
        assert self.lookup_may_end.wait(10)
        return FOUND


@pytest.fixture
def capture(monkeypatch):
    fake = Capture()
    monkeypatch.setattr(engine, "take_screenshot", fake.take_screenshot)
    monkeypatch.setattr(engine, "local_details", lambda: DETAILS)
    monkeypatch.setattr(engine, "locate", fake.locate)
    yield fake
    fake.lookup_may_end.set()


@pytest.fixture
def state(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.arm()
    return store


@pytest.fixture
def db(tmp_path):
    with Store(tmp_path / "spy.db") as store:
        yield store


def config(arm_delay=ARM_DELAY, send_delay=SEND_DELAY, interval=0.2):
    return Config(
        email=EmailConfig(
            sender="a@example.com", app_password="x", recipient="a@example.com"
        ),
        detector=DetectorConfig(poll_interval_seconds=interval),
        alert=AlertConfig(
            cooldown_seconds=COOLDOWN,
            arm_delay_seconds=arm_delay,
            alert_delay_seconds=send_delay,
        ),
        path=Path("config.toml"),
    )


class Rig:
    """An engine and its sealer, stepped by hand. Building a second one on the
    same files is what a restart does."""

    def __init__(self, db, state, **settings):
        self.db = db
        self.bus = EventBus(lambda: state.load().armed)
        self.sealer = engine.Sealer(db)
        self.engine = engine.Engine(
            self.bus, db, state, config(**settings), self.sealer
        )

    def input(self, at):
        self.bus.emit(Event(at, "input", "input.activity"))

    def trigger(self):
        """Arm, then input after the arming delay."""
        self.engine.step(ARMED_AT)
        self.input(INPUT_AT)
        self.engine.step(INPUT_AT)


@pytest.fixture
def rig(db, state, capture):
    return Rig(db, state)


def incidents(db):
    return db.list_incidents().records


def only_incident(db):
    (incident,) = incidents(db)
    return incident


def assert_chain_intact(db):
    """Every incident is chained, in number order, up to the recorded head."""
    query = db._connection().execute
    rows = query(
        "SELECT seq, created_ts, rule_id, severity, details_sha256, events_sha256, "
        "evidence_sha256, prev_hash, hash FROM incident ORDER BY seq"
    ).fetchall()
    meta = dict(query("SELECT key, value FROM meta").fetchall())
    head = (int(meta["chain_head_seq"]), meta["chain_head_hash"])
    result = verify_chain([ChainRecord(*row) for row in rows], head)
    assert result.ok, result.reason


def screenshot_files(db):
    return list(db.evidence_dir.glob("*.shot")) if db.evidence_dir.exists() else []


# Capture


def test_input_after_the_arming_delay_becomes_one_sealed_held_incident(
    rig, db, capture
):
    rig.trigger()
    rig.sealer.step()
    rig.engine.step(INPUT_AT + 1)

    incident = only_incident(db)
    assert (incident.status, incident.rule_id) == ("held", "input-while-armed")
    assert incident.details["location"] == FOUND.location
    assert [e.ts for e in db.incident_events(incident.seq).records] == [INPUT_AT]
    (evidence,) = db.list_evidence(incident.seq)
    assert db.read_evidence(evidence.id) == IMAGE
    assert capture.shots == 1
    assert_chain_intact(db)


def test_input_during_the_arming_delay_is_ignored(rig, db, capture):
    rig.engine.step(ARMED_AT)
    rig.input(ARMED_AT + 3)
    rig.engine.step(ARMED_AT + 3)
    rig.engine.step(ARMED_AT + 30)

    assert incidents(db) == ()
    assert capture.shots == 0


def test_the_incident_is_released_after_the_send_delay(rig, db, state):
    rig.trigger()
    rig.sealer.step()
    rig.engine.step(INPUT_AT + SEND_DELAY - 1)
    assert only_incident(db).status == "held"

    rig.engine.step(INPUT_AT + SEND_DELAY)

    assert only_incident(db).status == "queued"
    assert [d.incident_seq for d in db.unsent_deliveries()] == [1]
    assert state.load().last_alert_ts == INPUT_AT + SEND_DELAY


def test_one_alert_per_input_event_and_a_cooldown(rig, db):
    rig.trigger()
    rig.sealer.step()
    released = INPUT_AT + SEND_DELAY
    rig.engine.step(released)
    rig.engine.step(released + COOLDOWN + 1)  # no new input
    assert len(incidents(db)) == 1

    rig.input(released + COOLDOWN + 2)
    rig.engine.step(released + COOLDOWN + 2)

    assert len(incidents(db)) == 2


def test_input_during_the_cooldown_alerts_when_it_ends(rig, db):
    """As in v1: the cooldown delays an alert, it does not lose it."""
    rig.trigger()
    rig.sealer.step()
    released = INPUT_AT + SEND_DELAY
    rig.engine.step(released)
    rig.input(released + 10)
    rig.engine.step(released + 10)
    assert len(incidents(db)) == 1

    rig.engine.step(released + COOLDOWN)

    assert len(incidents(db)) == 2
    second = incidents(db)[1]
    assert [e.ts for e in db.incident_events(second.seq).records] == [released + 10]


# Cancel


def test_disarm_within_the_send_delay_cancels_and_keeps_no_screenshot(rig, db, state):
    rig.trigger()
    rig.sealer.step()
    state.disarm()
    rig.engine.step(INPUT_AT + 1)
    rig.engine.step(INPUT_AT + SEND_DELAY + 1)

    incident = only_incident(db)
    assert incident.status == "cancelled"
    assert incident.evidence_sha256 is not None  # the digest stays for the chain
    assert screenshot_files(db) == []
    assert db.list_evidence(incident.seq)[0].deleted_ts is not None
    assert db.unsent_deliveries() == ()
    assert_chain_intact(db)


def test_a_quick_disarm_and_arm_between_two_looks_still_cancels(rig, db, state):
    rig.trigger()
    rig.sealer.step()
    state.disarm()
    state.arm()
    rig.engine.step(INPUT_AT + SEND_DELAY + 1)

    assert only_incident(db).status == "cancelled"
    assert db.unsent_deliveries() == ()


@pytest.mark.parametrize("image", [IMAGE, None])
def test_disarm_while_capturing_seals_then_cancels(rig, db, state, capture, image):
    capture.image = image
    rig.trigger()
    state.disarm()
    rig.engine.step(INPUT_AT + 1)

    incident = only_incident(db)
    assert incident.status == "cancelled"
    assert incident.hash
    assert (incident.evidence_sha256 is None) == (image is None)
    assert screenshot_files(db) == []

    rig.sealer.step()  # the late lookup changes nothing
    assert only_incident(db) == incident
    assert_chain_intact(db)


# A slow network, and order


def test_a_hanging_lookup_delays_neither_the_screenshot_nor_a_disarm(
    rig, db, state, capture
):
    capture.lookup_may_end.clear()
    stop = threading.Event()
    sealing = threading.Thread(
        target=engine._seal_until, args=(rig.sealer, 0.01, stop), daemon=True
    )
    sealing.start()
    try:
        rig.trigger()
        assert capture.lookup_started.wait(5)
        assert len(screenshot_files(db)) == 1  # stored before the lookup ended

        state.disarm()
        rig.engine.step(INPUT_AT + 1)
        assert only_incident(db).status == "cancelled"

        state.arm()
        again = INPUT_AT + 20
        rig.engine.step(again)
        rig.input(again + ARM_DELAY + 1)
        rig.engine.step(again + ARM_DELAY + 1)
        assert capture.shots == 2
        assert len(screenshot_files(db)) == 1  # the new one, the old is gone

        capture.lookup_may_end.set()
        deadline = time.monotonic() + 5
        while incidents(db)[1].status != "held" and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        stop.set()
        sealing.join(5)

    assert [i.status for i in incidents(db)] == ["cancelled", "held"]
    assert_chain_intact(db)


def test_an_incident_lost_on_the_way_to_sealing_is_sealed_later(rig, db):
    rig.trigger()  # the sealer never runs
    rig.engine.step(INPUT_AT + engine.STALE_SECONDS)
    assert only_incident(db).status == "capturing"

    rig.engine.step(INPUT_AT + engine.STALE_SECONDS + 1)
    rig.engine.step(INPUT_AT + engine.STALE_SECONDS + 2)

    assert only_incident(db).status == "queued"
    assert_chain_intact(db)


# Restart


@pytest.mark.parametrize("sealed", [False, True])
def test_what_a_stop_left_behind_is_sealed_and_queued(db, state, capture, sealed):
    before = Rig(db, state)
    before.trigger()
    if sealed:
        before.sealer.step()
    state.start_disarmed()  # as `run` does; this must not cancel it

    Rig(db, state).engine.step(INPUT_AT + 100)

    incident = only_incident(db)
    assert incident.status == "queued"
    assert incident.hash
    assert incident.details["location"] == (FOUND.location if sealed else "unavailable")
    assert len(screenshot_files(db)) == 1
    assert [d.incident_seq for d in db.unsent_deliveries()] == [incident.seq]
    assert_chain_intact(db)


def test_restart_deletes_a_cancelled_screenshot_left_on_disk(db, state, capture):
    before = Rig(db, state)
    before.trigger()
    db.cancel_incident(1)  # stopped before the file was deleted
    assert len(screenshot_files(db)) == 1

    Rig(db, state).engine.step(INPUT_AT + 100)

    assert screenshot_files(db) == []
    assert only_incident(db).status == "cancelled"


# Failures


def test_no_screenshot_still_gives_a_sealed_incident(rig, db, capture):
    capture.image = None
    rig.trigger()
    rig.sealer.step()

    incident = only_incident(db)
    assert (incident.status, incident.evidence_sha256) == ("held", None)
    assert_chain_intact(db)


def test_a_screenshot_that_cannot_be_written_does_not_stop_the_incident(
    rig, db, monkeypatch
):
    def fail(*_args):
        raise StoreError("The screenshot was not saved: OSError")

    monkeypatch.setattr(db, "add_evidence", fail)
    rig.trigger()
    rig.sealer.step()

    assert only_incident(db).status == "held"


def test_encryption_failure_stores_no_plaintext_and_still_seals(
    tmp_path, state, capture
):
    class Broken:
        def protect(self, data):
            raise protect.ProtectError("no key")

        unprotect = protect

    with Store(tmp_path / "broken.db", protector=Broken()) as db:
        rig = Rig(db, state)
        rig.trigger()
        rig.sealer.step()
        rig.engine.step(INPUT_AT + SEND_DELAY)

        incident = only_incident(db)
        assert incident.status == "queued"
        assert incident.details is None
        assert screenshot_files(db) == []
        assert_chain_intact(db)


def test_a_failed_seal_is_tried_again(rig, db, monkeypatch):
    rig.trigger()
    real = db.seal_incident

    def busy(*_args, **_kwargs):
        raise StoreError("The database is busy")

    monkeypatch.setattr(db, "seal_incident", busy)
    with pytest.raises(StoreError):
        rig.sealer.step()
    monkeypatch.setattr(db, "seal_incident", real)
    rig.sealer.step()

    assert only_incident(db).status == "held"


# What is recorded


def test_only_own_events_are_recorded_while_disarmed(rig, db, state):
    rig.input(ARMED_AT - 1)  # emitted while armed, read after the disarm
    rig.bus.emit(Event(ARMED_AT, "self", "self.dropped", {"count": "3"}))
    state.disarm()
    rig.engine.step(ARMED_AT)

    assert [e.type for e in db.list_events().records] == ["self.dropped"]
    assert incidents(db) == ()


# The threads together


def test_run_engine_from_input_to_a_queued_incident(db, state, capture):
    detector = FakeDetector()
    stop = threading.Event()
    agent = threading.Thread(
        target=engine.run_engine,
        args=(
            detector,
            state,
            config(arm_delay=0, send_delay=0, interval=0.01),
            db,
            None,
            stop,
        ),
        daemon=True,
    )
    agent.start()
    try:
        deadline = time.monotonic() + 5
        while not db.list_incidents("queued").records:
            assert time.monotonic() < deadline, "no incident was queued"
            detector.bump(time.time())  # until the sensor and the engine are up
            time.sleep(0.05)
    finally:
        stop.set()
        agent.join(5)

    assert not agent.is_alive()
    assert_chain_intact(db)
