"""The v2 local database: schema, migrations and the armed state (ADR-003).

Only this module runs SQL. Each thread gets its own SQLite connection, because a
connection must not be shared by threads that write. Writes use explicit
transactions, so a change and its audit row are stored together or not at all.

This step covers the schema and the armed state. Event and incident records
come later (issue 2). Nothing calls this module from the running agent yet.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Self

log = logging.getLogger("spy.store")

BUSY_TIMEOUT_MS = 5000


class StoreError(Exception):
    """The database cannot be used. The message says why, for the person
    running spy."""


class NewerSchemaError(StoreError):
    """The database was written by a newer spy. It is left untouched."""


class _Corrupt(Exception):
    """Internal: the file is not a usable database."""


@dataclass(frozen=True)
class AgentState:
    armed: bool
    armed_since: float | None  # epoch seconds, None while disarmed
    revision: int  # goes up by one at every change


def _migrate_1(conn: sqlite3.Connection) -> None:
    """The v2.0 schema (SDD section 3.2)."""
    for statement in (
        "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "INSERT INTO meta (key, value) VALUES ('chain_head_seq', '0')",
        "INSERT INTO meta (key, value) VALUES ('chain_head_hash', '')",
        """CREATE TABLE agent_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            armed INTEGER NOT NULL CHECK (armed IN (0, 1)),
            armed_since REAL,
            revision INTEGER NOT NULL CHECK (revision >= 0))""",
        "INSERT INTO agent_state (id, armed, armed_since, revision) VALUES (1, 0, NULL, 0)",
        """CREATE TABLE audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            action TEXT NOT NULL,
            source TEXT NOT NULL,
            revision INTEGER NOT NULL,
            detail TEXT NOT NULL DEFAULT '')""",
        "CREATE INDEX audit_revision ON audit (revision)",
        """CREATE TABLE event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            sensor TEXT NOT NULL
                CHECK (sensor IN ('input', 'session', 'device', 'process', 'self')),
            type TEXT NOT NULL,
            attrs_json TEXT NOT NULL)""",
        # AUTOINCREMENT: a seq is never reused after a delete.
        """CREATE TABLE incident (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            created_ts INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN
                ('capturing', 'held', 'queued', 'sent', 'cancelled', 'expired')),
            details_json TEXT,
            details_sha256 TEXT,
            events_sha256 TEXT,
            evidence_sha256 TEXT,
            prev_hash TEXT,
            hash TEXT,
            verdict TEXT,
            note TEXT)""",
        """CREATE TABLE incident_event (
            incident_seq INTEGER NOT NULL REFERENCES incident (seq) ON DELETE CASCADE,
            event_id INTEGER NOT NULL REFERENCES event (id) ON DELETE CASCADE,
            PRIMARY KEY (incident_seq, event_id))""",
        "CREATE INDEX incident_event_event ON incident_event (event_id)",
        """CREATE TABLE evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_seq INTEGER NOT NULL REFERENCES incident (seq) ON DELETE CASCADE,
            kind TEXT NOT NULL,
            path TEXT NOT NULL,
            sha256 TEXT,
            expires_ts REAL,
            deleted_ts REAL)""",
        "CREATE INDEX evidence_incident ON evidence (incident_seq)",
        # A null incident_seq is the daily summary (FR-23).
        """CREATE TABLE delivery (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_seq INTEGER REFERENCES incident (seq) ON DELETE CASCADE,
            state TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_ts REAL,
            sent_ts REAL,
            last_error TEXT)""",
        "CREATE INDEX delivery_due ON delivery (state, next_attempt_ts)",
    ):
        conn.execute(statement)


# Ordered; the position is the schema version. Append only, never edit one that
# has shipped.
MIGRATIONS: list[Callable[[sqlite3.Connection], None]] = [_migrate_1]


def _schema_version(conn: sqlite3.Connection) -> int:
    """0 for a database with no `meta` table yet."""
    has_meta = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'"
    ).fetchone()
    if not has_meta:
        return 0
    row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    try:
        return int(row[0])
    except (TypeError, ValueError):
        raise StoreError("The database has no readable schema version") from None


class Store:
    """The database at `db_path`. The folder must already exist.

    `recovered` is the path a corrupt file was moved to, or None. The caller
    reports it (SDD section 3.6: a tamper notice, and a new chain)."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.recovered: Path | None = None
        self._local = threading.local()
        self._lock = threading.Lock()
        self._connections: list[sqlite3.Connection] = []
        self._closed = False
        if not self.db_path.parent.is_dir():
            raise StoreError(f"The data folder does not exist: {self.db_path.parent}")
        try:
            self._prepare()
        except _Corrupt as e:
            self.recovered = self._move_aside(str(e))
            self._prepare()  # a fresh file; a second failure is a real error

    def close(self) -> None:
        with self._lock:
            self._closed = True
        self._drop_connections()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # State

    def get_state(self) -> AgentState:
        row = (
            self._connection()
            .execute(
                "SELECT armed, armed_since, revision FROM agent_state WHERE id = 1"
            )
            .fetchone()
        )
        if row is None:
            raise StoreError("The armed state is missing from the database")
        return AgentState(bool(row[0]), row[1], row[2])

    def set_armed(self, armed: bool, source: str, detail: str = "") -> AgentState:
        """Arm or disarm. The new revision and its audit row are one transaction."""
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT armed, armed_since, revision FROM agent_state WHERE id = 1"
            ).fetchone()
            if row is None:
                raise StoreError("The armed state is missing from the database")
            now = time.time()
            if not armed:
                since = None
            elif row[0] and row[1] is not None:
                since = row[1]  # already armed: keep when it began
            else:
                since = now
            revision = row[2] + 1
            conn.execute(
                "UPDATE agent_state SET armed = ?, armed_since = ?, revision = ? WHERE id = 1",
                (int(armed), since, revision),
            )
            conn.execute(
                "INSERT INTO audit (ts, action, source, revision, detail) VALUES (?, ?, ?, ?, ?)",
                (now, "arm" if armed else "disarm", source, revision, detail),
            )
        return AgentState(armed, since, revision)

    def check_state_audit_consistency(self) -> bool:
        """False if the current revision has no audit row: the state was changed
        outside spy (FR-22). Revision 0 is the untouched start. Code with the same
        rights can forge both rows, so this catches casual edits only."""
        conn = self._connection()
        revision = self.get_state().revision
        if revision == 0:
            return True
        return (
            conn.execute(
                "SELECT 1 FROM audit WHERE revision = ? LIMIT 1", (revision,)
            ).fetchone()
            is not None
        )

    # Connections and transactions

    def _new_connection(self) -> sqlite3.Connection:
        try:
            # isolation_level=None: no hidden transactions; BEGIN is explicit.
            conn = sqlite3.connect(
                self.db_path,
                timeout=BUSY_TIMEOUT_MS / 1000,
                isolation_level=None,
                check_same_thread=False,  # only so close() can close them all
            )
            conn.execute(f"PRAGMA busy_timeout = {int(BUSY_TIMEOUT_MS)}")
            conn.execute("PRAGMA foreign_keys = ON")
        except sqlite3.Error as e:
            raise StoreError(f"Cannot open the database {self.db_path}: {e}") from e
        with self._lock:
            self._connections.append(conn)
        return conn

    def _connection(self) -> sqlite3.Connection:
        with self._lock:
            if self._closed:
                raise StoreError("The database is closed")
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._local.conn = self._new_connection()
        return conn

    def _drop_connections(self) -> None:
        with self._lock:
            connections, self._connections = self._connections, []
            self._local = threading.local()
        for conn in connections:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self._connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error as e:
            raise StoreError(f"The database is busy or unavailable: {e}") from e
        try:
            yield conn
            conn.execute("COMMIT")
        except sqlite3.Error as e:
            self._rollback(conn)
            raise StoreError(f"The change was not saved: {e}") from e
        except BaseException:
            self._rollback(conn)
            raise

    @staticmethod
    def _rollback(conn: sqlite3.Connection) -> None:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    # Opening

    def _prepare(self) -> None:
        """Check the file, refuse a newer schema, then migrate. Reads come
        before any write, so a refused database is not changed."""
        try:
            conn = self._connection()
            if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise _Corrupt("the integrity check failed")
            current = _schema_version(conn)
            latest = len(MIGRATIONS)
            if current > latest:
                raise NewerSchemaError(
                    f"The database has schema version {current}, but this spy supports "
                    f"up to {latest}. It was written by a newer spy and is left untouched."
                )
            conn.execute("PRAGMA journal_mode = WAL")
            self._migrate(conn, current, latest)
        except sqlite3.OperationalError as e:  # busy, read-only, cannot open
            self._drop_connections()
            raise StoreError(f"Cannot use the database {self.db_path}: {e}") from e
        except sqlite3.DatabaseError as e:  # not a database, malformed
            raise _Corrupt(str(e)) from e
        except BaseException:
            self._drop_connections()
            raise

    def _migrate(self, conn: sqlite3.Connection, current: int, latest: int) -> None:
        for version in range(current + 1, latest + 1):
            try:
                conn.execute("BEGIN IMMEDIATE")
                if _schema_version(conn) >= version:  # another process got here first
                    conn.execute("ROLLBACK")
                    continue
                MIGRATIONS[version - 1](conn)
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)",
                    (str(version),),
                )
                conn.execute("COMMIT")
            except Exception as e:
                self._rollback(conn)
                raise StoreError(
                    f"Migration to schema version {version} failed and was undone: {e}"
                ) from e
            log.info("Database migrated to schema version %d", version)

    def _move_aside(self, reason: str) -> Path:
        """Rename a corrupt database, and its WAL files, so none is lost."""
        self._drop_connections()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        target = self.db_path.with_name(f"{self.db_path.name}.corrupt-{stamp}")
        n = 1
        while target.exists():
            n += 1
            target = self.db_path.with_name(f"{self.db_path.name}.corrupt-{stamp}-{n}")
        try:
            self.db_path.rename(target)
            for suffix in ("-wal", "-shm"):
                side = self.db_path.with_name(self.db_path.name + suffix)
                if side.exists():
                    side.rename(target.with_name(target.name + suffix))
        except OSError as e:
            raise StoreError(
                f"The database is corrupt and cannot be moved aside: {e}"
            ) from e
        log.error(
            "Database was corrupt (%s) and was moved to %s",
            reason,
            target.name,
            extra={"event": "tamper"},
        )
        return target
