"""`spy verify` (issue 5): the database checked against its own chain and against
values kept elsewhere, without changing it."""

import sqlite3

import pytest

from spy import __main__ as cli
from spy.notifier import build_message
from spy.store import Store, StoreError, verify_store
from tests.test_notifier import make_details, make_email_cfg

IMAGE = b"\x89PNG stored screenshot"
PRIVATE_IP = "203.0.113.9"


class Protector:
    """Reversible stand-in for DPAPI, so the tests run everywhere."""

    def protect(self, data):
        return bytes(b ^ 0x5A for b in data)

    unprotect = protect


@pytest.fixture
def path(tmp_path):
    return tmp_path / "spy.db"


def build(path, count=3):
    """`count` released incidents; the (seq, hash) of each."""
    with Store(path, protector=Protector()) as db:
        witnesses = []
        for n in range(count):
            event = db.create_event(1.0 + n, "input", "input.activity", {"n": str(n)})
            seq = db.create_incident("rule", "high", {"ip": PRIVATE_IP}, [event.id]).seq
            db.add_evidence(seq, IMAGE)
            db.seal_incident(seq)
            db.queue_incident(seq)
            witnesses.append(db.witness(seq))
    return witnesses


def verify(path, expected=None):
    return verify_store(path, expected, protector=Protector())


def sql(path, statement, *values):
    conn = sqlite3.connect(path)
    with conn:
        conn.execute(statement, values)
    conn.close()


def test_an_untouched_store_is_ok_and_names_the_range(path):
    build(path)
    before = path.read_bytes()

    report = verify(path)

    assert (report.ok, report.first, report.last) == (True, 1, 3)
    assert report.message == "OK: incidents 1 to 3"
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE incident SET severity = 'low' WHERE seq = 2",
        "UPDATE incident SET details_json = 'bm90IGl0' WHERE seq = 2",
        "UPDATE event SET type = 'other' WHERE id = 2",
        "DELETE FROM evidence WHERE incident_seq = 2",
        "UPDATE incident SET hash = NULL, status = 'capturing' WHERE seq = 2",
    ],
)
def test_an_edited_record_is_named(path, statement):
    build(path)
    sql(path, statement)

    report = verify(path)

    assert not report.ok
    assert report.message.startswith("Broken at incident 2:")
    assert PRIVATE_IP not in report.message


def test_a_changed_or_removed_screenshot_is_named(path):
    build(path)
    shot = next((path.parent / "evidence").glob("2-*.shot"))

    shot.write_bytes(Protector().protect(b"another picture"))
    assert "incident 2: the screenshot was changed" in verify(path).message
    shot.unlink()
    assert "incident 2: stored content cannot be read" in verify(path).message


def test_a_record_removed_from_the_middle_is_named(path):
    build(path)
    sql(path, "DELETE FROM incident WHERE seq = 2")

    assert verify(path).message.startswith("Broken at incident 3:")


def test_removed_newest_records_show_against_the_head_and_the_mail(path):
    witnesses = build(path)
    sql(path, "DELETE FROM incident WHERE seq = 3")
    assert "chain head" in verify(path).message

    # Someone who also rewrites the head is caught only by the mailed values.
    sql(path, "UPDATE meta SET value = '2' WHERE key = 'chain_head_seq'")
    sql(
        path,
        "UPDATE meta SET value = ? WHERE key = 'chain_head_hash'",
        witnesses[1][1],
    )
    assert verify(path).ok
    report = verify(path, witnesses[2])
    assert (report.ok, report.message) == (
        False,
        "Mismatch: the expected incident 3 is missing",
    )


def test_expected_values_are_compared_or_reported_as_too_old(path):
    witnesses = build(path)

    assert verify(path, witnesses[1]).message.endswith(
        "incident 2 matches the expected hash"
    )
    assert "different hash" in verify(path, (2, "0" * 64)).message
    sql(path, "DELETE FROM incident WHERE seq = 1")  # as retention would
    report = verify(path, witnesses[0])
    assert report.ok
    assert "cannot be checked" in report.message


def test_cancelled_and_unsealed_incidents_are_not_problems(path):
    with Store(path, protector=Protector()) as db:
        cancelled = db.create_incident("rule", "high", {}).seq
        db.add_evidence(cancelled, IMAGE)
        db.cancel_incident(cancelled)
        db.drop_cancelled_screenshots()
        db.create_incident("rule", "high", {})  # still capturing
        assert verify(path).message == "OK: incidents 1 to 1"


def test_missing_empty_or_locked_databases_are_left_alone(path):
    with pytest.raises(StoreError, match="no v2 database"):
        verify(path)
    assert not path.exists()

    path.write_bytes(b"")
    with pytest.raises(StoreError, match="empty"):
        verify(path)
    assert path.read_bytes() == b""

    path.write_bytes(b"not a database" * 100)
    with pytest.raises(StoreError, match="cannot be read"):
        verify(path)
    assert list(path.parent.iterdir()) == [path]


def test_a_locked_database_gives_a_message(path, monkeypatch):
    build(path, 1)
    monkeypatch.setattr("spy.store.BUSY_TIMEOUT_MS", 50)
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA locking_mode = EXCLUSIVE")
    conn.execute("BEGIN EXCLUSIVE")
    conn.execute("UPDATE meta SET value = value")
    try:
        with pytest.raises(StoreError, match="cannot be read"):
            verify(path)
    finally:
        conn.close()


@pytest.mark.parametrize(
    "values",
    [("0", "a" * 64), ("x", "a" * 64), ("1", "a" * 63), ("1", "g" * 64)],
)
def test_malformed_expected_values_are_a_usage_error(values):
    with pytest.raises(SystemExit) as error:
        cli.main(["verify", "--expect", *values])
    assert error.value.code == 2


def test_the_command_exits_by_the_result(path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "default_database_path", lambda: path)
    assert cli.main(["verify"]) == 1
    assert "Not checked" in capsys.readouterr().err

    with Store(path) as _db:
        pass
    assert cli.main(["verify"]) == 0
    assert cli.main(["verify", "--expect", "1", "A" * 64]) == 1
    assert "OK: no sealed incidents yet" in capsys.readouterr().out


def test_the_alert_mail_carries_the_number_and_the_hash():
    msg = build_message(make_email_cfg(), make_details(), IMAGE, (7, "ab" * 32))

    assert (msg["X-Spy-Seq"], msg["X-Spy-Hash"]) == ("7", "ab" * 32)
    body = msg.get_body(("plain",)).get_content()
    assert "Incident:  7" in body
    assert "ab" * 32 in body
    assert build_message(make_email_cfg(), make_details(), None)["X-Spy-Seq"] is None
