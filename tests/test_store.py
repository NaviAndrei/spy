"""The v2 database (issue 1): schema, versions, corrupt files and the armed
state with its audit row."""

import hashlib
import os
import sqlite3
import stat
import threading
import time

import pytest

from spy import store as store_module
from spy.store import NewerSchemaError, Store, StoreError

TABLES = {
    "meta",
    "agent_state",
    "audit",
    "event",
    "incident",
    "incident_event",
    "evidence",
    "delivery",
}


def _tables(path):
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    finally:
        conn.close()
    return {name for (name,) in rows} - {"sqlite_sequence"}


def _meta(path):
    conn = sqlite3.connect(path)
    try:
        return dict(conn.execute("SELECT key, value FROM meta").fetchall())
    finally:
        conn.close()


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "spy.db"
    s = Store(path)
    yield s
    s.close()


# Fresh open and reopen


def test_fresh_open_creates_every_table_and_records_the_version(tmp_path):
    path = tmp_path / "spy.db"
    Store(path).close()
    assert TABLES <= _tables(path)
    meta = _meta(path)
    assert meta["schema_version"] == "1"
    assert meta["chain_head_seq"] == "0"
    assert meta["chain_head_hash"] == ""


def test_fresh_store_is_disarmed_at_revision_zero_and_not_recovered(db):
    state = db.get_state()
    assert (state.armed, state.armed_since, state.revision) == (False, None, 0)
    assert db.recovered is None


def test_connection_uses_wal_foreign_keys_and_busy_timeout(db):
    conn = db._connection()
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_reopen_changes_no_data_and_runs_no_migration_again(tmp_path, monkeypatch):
    path = tmp_path / "spy.db"
    first = Store(path)
    first.set_armed(True, "test")
    first.close()
    calls = []
    monkeypatch.setattr(store_module, "MIGRATIONS", [lambda conn: calls.append(1)] * 1)
    again = Store(path)
    try:
        assert calls == []
        assert again.get_state().revision == 1
        assert again.check_state_audit_consistency()
    finally:
        again.close()


def test_each_thread_gets_its_own_connection(db):
    seen = {}

    def work():
        seen["other"] = db._connection()

    t = threading.Thread(target=work)
    t.start()
    t.join()
    assert seen["other"] is not db._connection()


def test_closed_store_refuses_use(tmp_path):
    s = Store(tmp_path / "spy.db")
    s.close()
    with pytest.raises(StoreError, match="closed"):
        s.get_state()


def test_context_manager_closes(tmp_path):
    with Store(tmp_path / "spy.db") as s:
        s.get_state()
    with pytest.raises(StoreError):
        s.get_state()


# Schema rules


def test_foreign_keys_are_enforced(db):
    conn = db._connection()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO incident_event (incident_seq, event_id) VALUES (99, 99)"
        )


def test_delivery_allows_a_null_incident_for_the_daily_summary(db):
    conn = db._connection()
    conn.execute("INSERT INTO delivery (incident_seq, state) VALUES (NULL, 'queued')")
    assert conn.execute("SELECT COUNT(*) FROM delivery").fetchone()[0] == 1


def test_incident_seq_is_never_reused_after_a_delete(db):
    conn = db._connection()
    insert = (
        "INSERT INTO incident (created_ts, rule_id, severity, status) "
        "VALUES (1, 'r', 'high', 'capturing')"
    )
    conn.execute(insert)
    conn.execute(insert)
    conn.execute("DELETE FROM incident")
    cursor = conn.execute(insert)
    assert cursor.lastrowid == 3


def test_incident_has_the_digest_columns_and_an_integer_time(db):
    conn = db._connection()
    columns = {r[1]: r[2] for r in conn.execute("PRAGMA table_info(incident)")}
    assert {"events_sha256", "evidence_sha256", "details_sha256"} <= set(columns)
    assert columns["created_ts"] == "INTEGER"


def test_unknown_incident_status_and_sensor_are_rejected(db):
    conn = db._connection()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO incident (created_ts, rule_id, severity, status) "
            "VALUES (1, 'r', 'high', 'bogus')"
        )
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO event (ts, sensor, type, attrs_json) VALUES (1, 'x', 't', '{}')"
        )


# Armed state and audit


def test_set_armed_raises_the_revision_and_writes_an_audit_row(db):
    state = db.set_armed(True, "cli", "arm from test")
    assert state.armed and state.revision == 1 and state.armed_since is not None
    assert db.get_state() == state
    row = (
        db._connection()
        .execute("SELECT action, source, revision, detail FROM audit")
        .fetchone()
    )
    assert row == ("arm", "cli", 1, "arm from test")
    assert db.check_state_audit_consistency()


def test_disarm_clears_armed_since_and_audits(db):
    db.set_armed(True, "cli")
    state = db.set_armed(False, "tray")
    assert not state.armed and state.armed_since is None and state.revision == 2
    actions = [
        r[0] for r in db._connection().execute("SELECT action FROM audit ORDER BY id")
    ]
    assert actions == ["arm", "disarm"]


def test_arming_twice_keeps_the_original_start_time(db):
    first = db.set_armed(True, "cli")
    time.sleep(0.01)
    second = db.set_armed(True, "cli")
    assert second.armed_since == first.armed_since and second.revision == 2


def test_failed_audit_write_rolls_back_the_state_change(db):
    conn = db._connection()
    conn.execute("DROP TABLE audit")
    with pytest.raises(StoreError):
        db.set_armed(True, "cli")
    state = db.get_state()
    assert state.revision == 0 and not state.armed


def test_revision_without_an_audit_row_is_detected(db):
    db.set_armed(True, "cli")
    assert db.check_state_audit_consistency()
    db._connection().execute("UPDATE agent_state SET revision = revision + 1")
    assert not db.check_state_audit_consistency()


def test_removed_audit_row_is_detected(db):
    db.set_armed(True, "cli")
    db._connection().execute("DELETE FROM audit")
    assert not db.check_state_audit_consistency()


def test_missing_state_row_is_reported(db):
    db._connection().execute("DELETE FROM agent_state")
    with pytest.raises(StoreError, match="missing"):
        db.get_state()
    with pytest.raises(StoreError, match="missing"):
        db.set_armed(True, "cli")


# Versions and migrations


def test_newer_schema_is_refused_and_the_file_is_left_untouched(tmp_path):
    path = tmp_path / "spy.db"
    s = Store(path)
    s.set_armed(True, "cli")
    s._connection().execute("UPDATE meta SET value = '99' WHERE key = 'schema_version'")
    s.close()
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(NewerSchemaError, match="99"):
        Store(path)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert _meta(path)["schema_version"] == "99"
    assert [p.name for p in tmp_path.iterdir() if "corrupt" in p.name] == []


def test_unreadable_schema_version_is_an_error_not_a_corrupt_database(tmp_path):
    path = tmp_path / "spy.db"
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.execute("UPDATE meta SET value = 'abc' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()
    with pytest.raises(StoreError, match="schema version"):
        Store(path)
    assert path.exists()


def test_forward_migration_runs_in_order_and_records_each_version(
    tmp_path, monkeypatch
):
    path = tmp_path / "spy.db"
    Store(path).close()
    order = []

    def second(conn):
        order.append(2)
        conn.execute("CREATE TABLE extra_two (x INTEGER)")

    def third(conn):
        order.append(3)
        conn.execute("CREATE TABLE extra_three (x INTEGER)")

    monkeypatch.setattr(
        store_module, "MIGRATIONS", [store_module._migrate_1, second, third]
    )
    Store(path).close()
    assert order == [2, 3]
    assert _meta(path)["schema_version"] == "3"
    assert {"extra_two", "extra_three"} <= _tables(path)


def test_failed_migration_leaves_the_previous_version_intact(tmp_path, monkeypatch):
    path = tmp_path / "spy.db"
    s = Store(path)
    s.set_armed(True, "cli")
    s.close()

    def broken(conn):
        conn.execute("CREATE TABLE half_done (x INTEGER)")
        raise RuntimeError("boom")

    monkeypatch.setattr(store_module, "MIGRATIONS", [store_module._migrate_1, broken])
    with pytest.raises(StoreError, match="version 2"):
        Store(path)
    assert _meta(path)["schema_version"] == "1"
    assert "half_done" not in _tables(path)
    monkeypatch.undo()
    again = Store(path)
    try:
        assert again.get_state().revision == 1
    finally:
        again.close()


# Corrupt, missing and read-only


def test_corrupt_database_is_moved_aside_and_a_fresh_one_created(tmp_path):
    path = tmp_path / "spy.db"
    garbage = b"this is not a sqlite database " * 20
    path.write_bytes(garbage)
    s = Store(path)
    try:
        assert s.recovered is not None and s.recovered.parent == tmp_path
        assert s.recovered.read_bytes() == garbage
        assert "corrupt" in s.recovered.name
        assert s.get_state().revision == 0
    finally:
        s.close()
    assert TABLES <= _tables(path)


def test_truncated_database_is_treated_as_corrupt(tmp_path):
    path = tmp_path / "spy.db"
    s = Store(path)
    s.set_armed(True, "cli")
    s.close()
    data = path.read_bytes()
    path.write_bytes(data[: len(data) // 3])
    again = Store(path)
    try:
        assert again.recovered is not None
        assert again.get_state().revision == 0
    finally:
        again.close()


def test_second_corruption_does_not_overwrite_the_first_aside_file(
    tmp_path, monkeypatch
):
    path = tmp_path / "spy.db"
    monkeypatch.setattr(time, "strftime", lambda fmt: "20261202-000000")
    moved = []
    for _ in range(2):
        path.write_bytes(b"junk " * 50)
        s = Store(path)
        moved.append(s.recovered)
        s.close()
        path.unlink()
        for side in tmp_path.glob("spy.db-*"):
            side.unlink()
    assert moved[0] != moved[1] and all(p.exists() for p in moved)


def test_missing_data_folder_gives_a_clear_error(tmp_path):
    with pytest.raises(StoreError, match="does not exist"):
        Store(tmp_path / "nope" / "spy.db")


def test_a_folder_where_the_database_should_be_gives_a_clear_error(tmp_path):
    path = tmp_path / "spy.db"
    path.mkdir()
    with pytest.raises(StoreError, match="Cannot"):
        Store(path)


def test_read_only_database_gives_a_clear_error_not_a_traceback(tmp_path):
    path = tmp_path / "spy.db"
    Store(path).close()
    for side in tmp_path.glob("spy.db-*"):
        side.unlink()
    os.chmod(path, stat.S_IREAD)
    try:
        with pytest.raises(StoreError):
            s = Store(path)
            try:
                s.set_armed(True, "cli")
            finally:
                s.close()
    finally:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


# Concurrent writers


def _hold_write_lock(path):
    other = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")
    return other


def test_write_waits_for_a_short_lock_within_the_busy_timeout(tmp_path):
    path = tmp_path / "spy.db"
    s = Store(path)
    other = _hold_write_lock(path)
    threading.Timer(0.3, lambda: other.execute("COMMIT")).start()
    try:
        assert s.set_armed(True, "cli").revision == 1
    finally:
        s.close()
        other.close()


def test_write_fails_with_a_clear_error_when_the_lock_outlasts_the_timeout(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(store_module, "BUSY_TIMEOUT_MS", 150)
    path = tmp_path / "spy.db"
    s = Store(path)
    other = _hold_write_lock(path)
    try:
        started = time.monotonic()
        with pytest.raises(StoreError, match="busy"):
            s.set_armed(True, "cli")
        assert time.monotonic() - started < 3
        assert s.get_state().revision == 0
    finally:
        other.execute("ROLLBACK")
        other.close()
        s.close()


def test_two_threads_arming_at_once_both_succeed_with_distinct_revisions(db):
    revisions = []

    def work():
        revisions.append(db.set_armed(True, "thread").revision)

    threads = [threading.Thread(target=work) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(revisions) == [1, 2, 3, 4]
    assert db.check_state_audit_consistency()
