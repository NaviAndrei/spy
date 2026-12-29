"""The v2 local database: schema, migrations, the armed state and the event,
incident, evidence and delivery records (ADR-003).

Only this module runs SQL. Each thread gets its own SQLite connection, because a
connection must not be shared by threads that write. Writes use explicit
transactions, so a change and its audit row are stored together or not at all.

Event attributes, incident details and screenshot files are encrypted through a
protector (spy.protect by default, ADR-008). Digests are taken of the plaintext,
as canonical JSON (the form of spy.chain) for details and events and as the raw
bytes for a screenshot. If encryption fails the record is kept without that
content: plaintext is never written. No log line or exception message holds
decrypted content (NFR-11).

Sealing puts an incident into the hash chain (spy.chain) and moves the chain
head in the same transaction. Incidents are sealed in the order of their
numbers: sealing one first seals any earlier one still waiting.

Sending (spy.delivery) and retention are not here. Only the v2 preview engine
and its sender call this module.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, Self

from spy import protect
from spy.chain import ChainRecord, compute_hash, verify_chain

log = logging.getLogger("spy.store")

BUSY_TIMEOUT_MS = 5000

# The incident lifecycle of SDD section 3.2. A status with no entry is final.
INCIDENT_TRANSITIONS: dict[str, frozenset[str]] = {
    "capturing": frozenset({"held", "cancelled"}),
    "held": frozenset({"queued", "cancelled"}),
    "queued": frozenset({"queued", "sent", "expired"}),
}
INCIDENT_STATUSES = ("capturing", "held", "queued", "sent", "cancelled", "expired")

# Only a queued delivery can still change.
DELIVERY_STATES = ("queued", "sent", "cancelled", "expired")

SCREENSHOT = "screenshot"

_PROTECT_FAILURES = (protect.ProtectError, OSError)
# ValueError covers bad base64, bad UTF-8 and bad JSON.
_READ_FAILURES = (*_PROTECT_FAILURES, ValueError, TypeError)

# Queries are whole literals; only fixed clauses and placeholders are appended.
_SELECT_INCIDENT = (
    "SELECT seq, created_ts, rule_id, severity, status, details_json, "
    "details_sha256, events_sha256, evidence_sha256, prev_hash, hash, verdict, note "
    "FROM incident"
)
_SELECT_EVENT = "SELECT id, ts, sensor, type, attrs_json FROM event"
_SELECT_EVIDENCE = (
    "SELECT id, incident_seq, kind, path, sha256, expires_ts, deleted_ts FROM evidence"
)
_SELECT_DELIVERY = (
    "SELECT id, incident_seq, state, attempts, next_attempt_ts, sent_ts, last_error "
    "FROM delivery"
)


class StoreError(Exception):
    """The database cannot be used. The message says why, for the person
    running spy."""


class NewerSchemaError(StoreError):
    """The database was written by a newer spy. It is left untouched."""


class NotFoundError(StoreError):
    """No record has that number."""


class TransitionError(StoreError):
    """The record's state does not allow this change."""


class UnreadableRecordError(StoreError):
    """A stored record cannot be decrypted or read. The message holds no data."""


class _Corrupt(Exception):
    """Internal: the file is not a usable database."""


@dataclass(frozen=True)
class AgentState:
    armed: bool
    armed_since: float | None  # epoch seconds, None while disarmed
    revision: int  # goes up by one at every change


class Protector(Protocol):
    """Encryption as spy.protect provides it. A failure raises ProtectError or
    OSError."""

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


@dataclass(frozen=True)
class StoredEvent:
    id: int
    ts: float
    sensor: str
    type: str
    attrs: dict[str, str] | None  # None: they could not be encrypted


@dataclass(frozen=True)
class Incident:
    seq: int
    created_ts: int  # epoch milliseconds
    rule_id: str
    severity: str
    status: str
    details: dict[str, Any] | None  # None: they could not be encrypted
    details_sha256: str | None
    events_sha256: str | None  # None: a linked event's attributes are not available
    evidence_sha256: str | None  # None: no screenshot stored
    prev_hash: str | None
    hash: str | None
    verdict: str | None
    note: str | None


@dataclass(frozen=True)
class Evidence:
    id: int
    incident_seq: int
    kind: str
    path: str  # file name inside the evidence folder
    sha256: str | None
    expires_ts: float | None
    deleted_ts: float | None


@dataclass(frozen=True)
class Delivery:
    id: int
    incident_seq: int | None  # None: the daily summary (FR-23)
    state: str
    attempts: int
    next_attempt_ts: float | None  # None: due now
    sent_ts: float | None
    last_error: str | None


@dataclass(frozen=True)
class ReadResult[T]:
    """The records that could be read, and the numbers of those that could not."""

    records: tuple[T, ...]
    unreadable: tuple[int, ...] = ()


def _canonical(value: object) -> bytes:
    """Canonical JSON, as spy.chain writes it. `surrogatepass` keeps untrusted
    text with a lone surrogate, such as a damaged device name."""
    text = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8", "surrogatepass")


def _plain_json(what: str, value: Mapping) -> bytes:
    """The canonical bytes of a mapping that reads back exactly as given."""
    try:
        data = _canonical(dict(value))
        exact = json.loads(data) == dict(value)
    except (TypeError, ValueError, RecursionError):
        exact = False
    # Raised outside the handler, so no error that quotes the content is chained.
    if not exact:
        raise StoreError(f"The {what} are not plain JSON data")
    return data


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def default_database_path() -> Path:
    from spy.config import app_data_dir

    return app_data_dir() / "spy.db"


def unsent_summary(db_path: Path) -> tuple[int, str | None] | None:
    """How many deliveries wait, and the latest error among them; None if there
    is no database or it cannot be read. For `status`: the file is opened
    read-only, so it is never created, migrated or moved aside."""
    if not db_path.is_file():
        return None
    try:
        conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM delivery WHERE state = 'queued'"
            ).fetchone()[0]
            error = conn.execute(
                "SELECT last_error FROM delivery WHERE state = 'queued' "
                "AND last_error IS NOT NULL ORDER BY next_attempt_ts DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return count, error[0] if error else None


@dataclass(frozen=True)
class VerifyReport:
    """What `verify_store` found. `first` and `last` are the sealed range checked,
    None if there is no sealed incident. `message` holds numbers and reasons only,
    never incident content."""

    ok: bool
    first: int | None
    last: int | None
    message: str


def verify_store(
    db_path: Path,
    expected: tuple[int, str] | None = None,
    *,
    protector: Protector = protect,
    evidence_dir: Path | None = None,
) -> VerifyReport:
    """Check the chain, the chain head and the stored content against the digests.
    The file is opened read-only. `expected` is a sequence number and hash kept
    elsewhere, such as in an alert mail. Raises StoreError if the database cannot
    be checked."""
    db_path = Path(db_path)
    if not db_path.is_file():
        raise StoreError("There is no v2 database yet, so there is nothing to check")
    folder = Path(evidence_dir) if evidence_dir else db_path.parent / "evidence"
    try:
        conn = sqlite3.connect(
            db_path.resolve().as_uri() + "?mode=ro",
            uri=True,
            timeout=BUSY_TIMEOUT_MS / 1000,
            isolation_level=None,
        )
        try:
            conn.execute("BEGIN")  # one snapshot, while the watcher may be writing
            version = _schema_version(conn)
            if version == 0:
                raise StoreError("The database is empty, so there is nothing to check")
            if version > len(MIGRATIONS):
                raise StoreError("The database was written by a newer spy")
            return _verify(conn, expected, protector, folder)
        finally:
            conn.close()
    except sqlite3.Error as e:
        raise StoreError(f"The database cannot be read: {e}") from e


def _verify(
    conn: sqlite3.Connection,
    expected: tuple[int, str] | None,
    protector: Protector,
    folder: Path,
) -> VerifyReport:
    rows = conn.execute(
        "SELECT seq, created_ts, rule_id, severity, details_sha256, events_sha256, "
        "evidence_sha256, prev_hash, hash, status, details_json "
        "FROM incident ORDER BY seq"
    ).fetchall()
    # The newest ones may still be capturing: they are not in the chain yet.
    while rows and rows[-1][8] is None and rows[-1][9] == "capturing":
        rows.pop()
    records = [ChainRecord(*r[:7], prev_hash=r[7], hash=r[8]) for r in rows]
    first = records[0].seq if records else None
    last = records[-1].seq if records else None

    def broken(message: str) -> VerifyReport:
        return VerifyReport(False, first, last, message)

    chain = verify_chain(records)
    bad_seq, reason = chain.first_broken_seq, chain.reason
    for row in rows:
        if bad_seq is not None and row[0] >= bad_seq:
            break
        problem = _content_problem(conn, row, protector, folder)
        if problem:
            bad_seq, reason = row[0], problem
            break
    if bad_seq is not None:
        return broken(f"Broken at incident {bad_seq}: {reason}")

    meta = dict(
        conn.execute(
            "SELECT key, value FROM meta "
            "WHERE key IN ('chain_head_seq', 'chain_head_hash')"
        ).fetchall()
    )
    head = (meta.get("chain_head_seq"), meta.get("chain_head_hash"))
    newest = (str(last), records[-1].hash) if records else ("0", "")
    # With every record expired, the head is all that is left of the chain.
    if records and head != newest:
        return broken(
            f"Broken at incident {head[0]}: the chain head does not match "
            "the newest record"
        )

    note = ""
    if expected is not None:
        seq, digest = expected
        if first is not None and seq < first:
            note = (
                f"; incident {seq} is older than the oldest kept one, "
                "so it cannot be checked"
            )
        else:
            found = next((r.hash for r in records if r.seq == seq), None)
            if found is None:
                return broken(f"Mismatch: the expected incident {seq} is missing")
            if found != digest:
                return broken(f"Mismatch: incident {seq} has a different hash")
            note = f"; incident {seq} matches the expected hash"
    if not records:
        return VerifyReport(True, None, None, "OK: no sealed incidents yet")
    return VerifyReport(True, first, last, f"OK: incidents {first} to {last}{note}")


def _content_problem(
    conn: sqlite3.Connection, row: tuple, protector: Protector, folder: Path
) -> str | None:
    """Why the stored content of a sealed incident does not fit its digests.
    Content that was deliberately removed is not a problem; its digest stays."""
    seq, details_sha, events_sha, evidence_sha = row[0], row[4], row[5], row[6]
    status, details = row[9], row[10]
    try:
        if details is not None:
            blob = base64.b64decode(details, validate=True)
            if _sha256(protector.unprotect(blob)) != details_sha:
                return "the details were changed"
        if events_sha is not None:
            events = [
                {
                    "ts": ts,
                    "sensor": sensor,
                    "type": type_,
                    "attrs": json.loads(
                        protector.unprotect(base64.b64decode(attrs, validate=True))
                    ),
                }
                for _id, ts, sensor, type_, attrs in Store._linked_event_rows(conn, seq)
            ]
            if _sha256(_canonical(events)) != events_sha:
                return "the events were changed"
        if evidence_sha is not None:
            shot = conn.execute(
                "SELECT path, deleted_ts FROM evidence "
                "WHERE incident_seq = ? AND kind = ?",
                (seq, SCREENSHOT),
            ).fetchone()
            if shot is None:
                return "the screenshot record is missing"
            if shot[1] is None:
                path = folder / Path(shot[0]).name
                # A cancel deletes the file first and records it just after.
                gone = status == "cancelled" and not path.exists()
                if not gone and (
                    _sha256(protector.unprotect(path.read_bytes())) != evidence_sha
                ):
                    return "the screenshot was changed"
    except _READ_FAILURES as e:
        return f"stored content cannot be read ({type(e).__name__})"
    return None


class Store:
    """The database at `db_path`. The folder must already exist.

    `recovered` is the path a corrupt file was moved to, or None. The caller
    reports it (SDD section 3.6: a tamper notice, and a new chain).

    Screenshots go to `evidence_dir`, by default `evidence` next to the
    database."""

    def __init__(
        self,
        db_path: Path,
        *,
        protector: Protector = protect,
        evidence_dir: Path | None = None,
    ):
        self.db_path = Path(db_path)
        self.evidence_dir = (
            Path(evidence_dir) if evidence_dir else self.db_path.parent / "evidence"
        )
        self._protector = protector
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
                "SELECT 1 FROM audit WHERE revision = ? "
                "AND action IN ('arm', 'disarm') LIMIT 1",
                (revision,),
            ).fetchone()
            is not None
        )

    # Events

    def create_event(
        self, ts: float, sensor: str, type: str, attrs: Mapping[str, str]
    ) -> StoredEvent:
        """Store one event. If the attributes cannot be encrypted the event is
        kept without them."""
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in attrs.items()):
            raise StoreError("Event attributes must be text")
        blob = self._seal(_plain_json("event attributes", attrs), "event attributes")
        with self._transaction() as conn:
            cursor = conn.execute(
                "INSERT INTO event (ts, sensor, type, attrs_json) VALUES (?, ?, ?, ?)",
                (ts, sensor, type, blob or ""),
            )
        return StoredEvent(
            cursor.lastrowid, ts, sensor, type, dict(attrs) if blob else None
        )

    def get_event(self, event_id: int) -> StoredEvent:
        row = self._row(_SELECT_EVENT + " WHERE id = ?", "event", event_id)
        return self._event(row)

    def list_events(self) -> ReadResult[StoredEvent]:
        rows = self._rows(_SELECT_EVENT + " ORDER BY id")
        return self._readable(rows, self._event, "event")

    def incident_events(self, seq: int) -> ReadResult[StoredEvent]:
        rows = self._linked_event_rows(self._connection(), seq)
        return self._readable(rows, self._event, "event")

    # Incidents

    def create_incident(
        self,
        rule_id: str,
        severity: str,
        details: Mapping[str, Any],
        event_ids: Iterable[int] = (),
        created_ts: int | None = None,
    ) -> Incident:
        """Store a new incident in `capturing`, with its links, in one
        transaction. If the details cannot be encrypted the incident is kept
        with their digest only."""
        if created_ts is None:
            created_ts = time.time_ns() // 1_000_000
        if not isinstance(created_ts, int):
            raise StoreError("created_ts must be whole epoch milliseconds")
        plain = _plain_json("incident details", details)
        blob = self._seal(plain, "incident details")
        with self._transaction() as conn:
            cursor = conn.execute(
                "INSERT INTO incident (created_ts, rule_id, severity, status, "
                "details_json, details_sha256) VALUES (?, ?, ?, 'capturing', ?, ?)",
                (created_ts, rule_id, severity, blob, _sha256(plain)),
            )
            seq = cursor.lastrowid
            self._link(conn, seq, event_ids)
        # Built from the input: nothing needs to be decrypted to return it.
        row = self._row(_SELECT_INCIDENT + " WHERE seq = ?", "incident", seq)
        stored = json.loads(plain) if blob else None
        return Incident(*row[:5], stored, *row[6:])

    def link_events(self, seq: int, event_ids: Iterable[int]) -> None:
        """Add events to an incident that is still `capturing`; its digests are
        fixed once it leaves that status."""
        with self._transaction() as conn:
            self._require_capturing(conn, seq)
            self._link(conn, seq, event_ids)

    def get_incident(self, seq: int) -> Incident:
        row = self._row(_SELECT_INCIDENT + " WHERE seq = ?", "incident", seq)
        return self._incident(row)

    def list_incidents(self, *statuses: str) -> ReadResult[Incident]:
        """Oldest first; all of them, or those with one of `statuses`."""
        query = _SELECT_INCIDENT
        if statuses:
            query += " WHERE status IN (" + ", ".join("?" * len(statuses)) + ")"
        rows = self._rows(query + " ORDER BY seq", statuses)
        return self._readable(rows, self._incident, "incident")

    def created_ts(self, seq: int) -> int:
        """Epoch milliseconds. Nothing is decrypted."""
        query = "SELECT created_ts FROM incident WHERE seq = ?"
        return self._row(query, "incident", seq)[0]

    def witness(self, seq: int) -> tuple[int, str] | None:
        """The number and hash of a sealed incident, to be kept somewhere else.
        Nothing is decrypted."""
        query = "SELECT hash FROM incident WHERE seq = ?"
        digest = self._row(query, "incident", seq)[0]
        return (seq, digest) if digest else None

    def set_incident_status(self, seq: int, status: str) -> None:
        """Move an incident along its lifecycle. Nothing is decrypted, so an
        unreadable incident can still be moved."""
        with self._transaction() as conn:
            current = self._status(conn, seq)
            if status not in INCIDENT_TRANSITIONS.get(current, ()):
                allowed = status if status in INCIDENT_STATUSES else "an unknown status"
                raise TransitionError(
                    f"Incident {seq} cannot go from {current} to {allowed}"
                )
            conn.execute("UPDATE incident SET status = ? WHERE seq = ?", (status, seq))

    def pending_incidents(self) -> tuple[tuple[int, str, int], ...]:
        """(seq, status, created_ts) of those not yet released or cancelled,
        oldest first. Nothing is decrypted, so none can be missed."""
        return tuple(
            self._rows(
                "SELECT seq, status, created_ts FROM incident "
                "WHERE status IN ('capturing', 'held') ORDER BY seq"
            )
        )

    def seal_incident(self, seq: int, details: Mapping[str, Any] | None = None) -> bool:
        """Chain a `capturing` incident and move it to `held`, replacing its
        details if `details` are given. False if it is no longer capturing. If
        the new details cannot be encrypted the old ones stay."""
        plain = blob = None
        if details is not None:
            plain = _plain_json("incident details", details)
            blob = self._seal(plain, "incident details")
        with self._transaction() as conn:
            if self._status(conn, seq) != "capturing":
                return False
            if blob is not None:
                conn.execute(
                    "UPDATE incident SET details_json = ?, details_sha256 = ? "
                    "WHERE seq = ?",
                    (blob, _sha256(plain), seq),
                )
            self._chain_through(conn, seq)
            conn.execute("UPDATE incident SET status = 'held' WHERE seq = ?", (seq,))
        return True

    def cancel_incident(self, seq: int) -> None:
        """Cancel a `capturing` or `held` incident. One not yet sealed is sealed
        with what exists first, so no number is missing from the chain."""
        with self._transaction() as conn:
            current = self._status(conn, seq)
            if "cancelled" not in INCIDENT_TRANSITIONS.get(current, ()):
                raise TransitionError(
                    f"Incident {seq} is {current}, too late to cancel"
                )
            self._chain_through(conn, seq)
            conn.execute(
                "UPDATE incident SET status = 'cancelled' WHERE seq = ?", (seq,)
            )

    def queue_incident(self, seq: int) -> None:
        """Release a `held` incident: `queued`, with its delivery, or neither."""
        with self._transaction() as conn:
            current = self._status(conn, seq)
            if current != "held":
                raise TransitionError(f"Incident {seq} is {current}, not held")
            conn.execute("UPDATE incident SET status = 'queued' WHERE seq = ?", (seq,))
            conn.execute(
                "INSERT INTO delivery (incident_seq, state) VALUES (?, 'queued')",
                (seq,),
            )

    def drop_cancelled_screenshots(self) -> None:
        """Delete the screenshot files of cancelled incidents. The digests stay,
        so the chain still verifies. A file that cannot be deleted is logged and
        tried again at the next call."""
        rows = self._rows(
            "SELECT evidence.id, path FROM evidence "
            "JOIN incident ON seq = incident_seq "
            "WHERE status = 'cancelled' AND deleted_ts IS NULL"
        )
        for evidence_id, name in rows:
            try:
                (self.evidence_dir / Path(name).name).unlink(missing_ok=True)
            except OSError as e:
                log.error(
                    "Could not delete cancelled evidence %d: %s",
                    evidence_id,
                    type(e).__name__,
                )
                continue
            with self._transaction() as conn:
                conn.execute(
                    "UPDATE evidence SET deleted_ts = ? WHERE id = ?",
                    (time.time(), evidence_id),
                )

    def _chain_through(self, conn: sqlite3.Connection, seq: int) -> None:
        """Seal `seq` and every earlier incident not yet sealed, oldest first."""
        unsealed = conn.execute(
            "SELECT seq, created_ts, rule_id, severity, details_sha256, "
            "events_sha256, evidence_sha256, status FROM incident "
            "WHERE seq <= ? AND hash IS NULL ORDER BY seq",
            (seq,),
        ).fetchall()
        head = conn.execute(
            "SELECT value FROM meta WHERE key = 'chain_head_hash'"
        ).fetchone()
        if head is None:
            raise StoreError("The chain head is missing from the database")
        previous = head[0]
        for *fields, status in unsealed:
            digest = compute_hash(ChainRecord(*fields, prev_hash=previous))
            # An earlier one left behind is complete enough to be released.
            if status == "capturing" and fields[0] != seq:
                status = "held"
            conn.execute(
                "UPDATE incident SET prev_hash = ?, hash = ?, status = ? WHERE seq = ?",
                (previous, digest, status, fields[0]),
            )
            conn.execute(
                "UPDATE meta SET value = ? WHERE key = 'chain_head_seq'",
                (str(fields[0]),),
            )
            conn.execute(
                "UPDATE meta SET value = ? WHERE key = 'chain_head_hash'", (digest,)
            )
            previous = digest

    # Evidence

    def add_evidence(
        self, seq: int, image: bytes, expires_ts: float | None = None
    ) -> Evidence | None:
        """Encrypt a screenshot to a file and record it, for an incident that is
        still `capturing`. None if it cannot be encrypted: nothing is written
        and the incident continues as text only. A failed write leaves neither
        file nor row."""
        digest = _sha256(image)
        try:
            blob = self._protector.protect(image)
        except _PROTECT_FAILURES as e:  # write nothing
            self._log_encryption_failure("screenshot", e)
            return None
        name = f"{seq}-{uuid.uuid4().hex}.shot"
        path = self.evidence_dir / name
        tmp = path.with_suffix(".tmp")
        saved = False
        try:
            self.evidence_dir.mkdir(exist_ok=True)
            with tmp.open("xb") as stream:
                stream.write(blob)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
            # The row comes after the file, so no row points at nothing.
            with self._transaction() as conn:
                self._require_capturing(conn, seq)
                if conn.execute(
                    "SELECT 1 FROM evidence WHERE incident_seq = ? AND kind = ?",
                    (seq, SCREENSHOT),
                ).fetchone():
                    raise StoreError(f"Incident {seq} already has a screenshot")
                cursor = conn.execute(
                    "INSERT INTO evidence (incident_seq, kind, path, sha256, expires_ts) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (seq, SCREENSHOT, name, digest, expires_ts),
                )
                conn.execute(
                    "UPDATE incident SET evidence_sha256 = ? WHERE seq = ?",
                    (digest, seq),
                )
            saved = True
        except OSError as e:
            raise StoreError(f"The screenshot was not saved: {type(e).__name__}") from e
        finally:
            if not saved:
                self._discard(tmp, path)
        return Evidence(
            cursor.lastrowid, seq, SCREENSHOT, name, digest, expires_ts, None
        )

    def list_evidence(self, seq: int) -> tuple[Evidence, ...]:
        rows = self._rows(
            _SELECT_EVIDENCE + " WHERE incident_seq = ? ORDER BY id", (seq,)
        )
        return tuple(Evidence(*row) for row in rows)

    def read_evidence(self, evidence_id: int) -> bytes:
        """The decrypted bytes of one screenshot."""
        row = self._row(_SELECT_EVIDENCE + " WHERE id = ?", "evidence", evidence_id)
        try:
            # Only the file name is used: an edited row cannot point elsewhere.
            blob = (self.evidence_dir / Path(row[3]).name).read_bytes()
            return self._protector.unprotect(blob)
        except _READ_FAILURES as e:
            reason = type(e).__name__
        self._report_unreadable("evidence", evidence_id, reason)
        raise UnreadableRecordError(f"Evidence {evidence_id} cannot be read")

    # Deliveries

    def create_delivery(
        self, incident_seq: int | None, next_attempt_ts: float | None = None
    ) -> Delivery:
        """Queue a delivery. With no incident it is the daily summary."""
        with self._transaction() as conn:
            cursor = conn.execute(
                "INSERT INTO delivery (incident_seq, state, next_attempt_ts) "
                "VALUES (?, 'queued', ?)",
                (incident_seq, next_attempt_ts),
            )
        return Delivery(
            cursor.lastrowid, incident_seq, "queued", 0, next_attempt_ts, None, None
        )

    def get_delivery(self, delivery_id: int) -> Delivery:
        query = _SELECT_DELIVERY + " WHERE id = ?"
        return Delivery(*self._row(query, "delivery", delivery_id))

    def update_delivery(self, delivery: Delivery) -> None:
        """Save a changed delivery. Its incident cannot change. `last_error` is
        stored as plain text, so it must hold no incident content."""
        with self._transaction() as conn:
            self._update_delivery(conn, delivery)

    def record_delivery_result(self, delivery: Delivery, ts: float) -> None:
        """Save the outcome of one send with its audit row (NFR-14); a sent one
        also moves its incident to `sent`. All in one transaction."""
        outcome = "sent" if delivery.state == "sent" else delivery.last_error
        with self._transaction() as conn:
            self._update_delivery(conn, delivery)
            if delivery.state == "sent":
                conn.execute(
                    "UPDATE incident SET status = 'sent' "
                    "WHERE seq = ? AND status = 'queued'",
                    (delivery.incident_seq,),
                )
            conn.execute(
                "INSERT INTO audit (ts, action, source, revision, detail) "
                "SELECT ?, 'delivery', 'sender', revision, ? FROM agent_state",
                (
                    ts,
                    (
                        f"incident {delivery.incident_seq}, "
                        f"attempt {delivery.attempts}: {outcome}"
                    ),
                ),
            )

    def _update_delivery(self, conn: sqlite3.Connection, delivery: Delivery) -> None:
        if delivery.state not in DELIVERY_STATES:
            raise TransitionError("Unknown delivery state")
        row = conn.execute(
            "SELECT state FROM delivery WHERE id = ?", (delivery.id,)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"There is no delivery {delivery.id}")
        if row[0] != "queued":
            raise TransitionError(f"Delivery {delivery.id} is already final")
        conn.execute(
            "UPDATE delivery SET state = ?, attempts = ?, next_attempt_ts = ?, "
            "sent_ts = ?, last_error = ? WHERE id = ?",
            (
                delivery.state,
                delivery.attempts,
                delivery.next_attempt_ts,
                delivery.sent_ts,
                delivery.last_error,
                delivery.id,
            ),
        )

    def unsent_deliveries(self) -> tuple[Delivery, ...]:
        rows = self._rows(_SELECT_DELIVERY + " WHERE state = 'queued' ORDER BY id")
        return tuple(Delivery(*row) for row in rows)

    def due_deliveries(self, now: float) -> tuple[Delivery, ...]:
        rows = self._rows(
            _SELECT_DELIVERY + " WHERE state = 'queued' "
            "AND (next_attempt_ts IS NULL OR next_attempt_ts <= ?) ORDER BY id",
            (now,),
        )
        return tuple(Delivery(*row) for row in rows)

    # Record helpers

    def _seal(self, data: bytes, what: str) -> str | None:
        """Encrypted and base64 encoded for a text column, or None."""
        try:
            return base64.b64encode(self._protector.protect(data)).decode("ascii")
        except _PROTECT_FAILURES as e:  # write nothing
            self._log_encryption_failure(what, e)
            return None

    @staticmethod
    def _log_encryption_failure(what: str, error: Exception) -> None:
        # The type only: a message could quote what was being encrypted.
        log.error(
            "Encryption failed, nothing was stored for the %s: %s",
            what,
            type(error).__name__,
        )

    def _open(self, blob: str) -> Any:
        return json.loads(
            self._protector.unprotect(base64.b64decode(blob, validate=True))
        )

    @staticmethod
    def _report_unreadable(kind: str, number: int, reason: str) -> None:
        log.error("Cannot read %s %d: %s", kind, number, reason)

    def _decrypted(self, kind: str, number: int, blob: str) -> dict:
        try:
            value = self._open(blob)
            if isinstance(value, dict):
                return value
            reason = "not a mapping"
        except _READ_FAILURES as e:
            reason = type(e).__name__
        self._report_unreadable(kind, number, reason)
        raise UnreadableRecordError(f"The {kind} {number} cannot be read")

    def _event(self, row: tuple) -> StoredEvent:
        number, ts, sensor, type_, blob = row
        attrs = None if blob == "" else self._decrypted("event", number, blob)
        return StoredEvent(number, ts, sensor, type_, attrs)

    def _incident(self, row: tuple) -> Incident:
        blob = row[5]
        details = None if blob is None else self._decrypted("incident", row[0], blob)
        return Incident(*row[:5], details, *row[6:])

    @staticmethod
    def _readable[T](
        rows: list[tuple], build: Callable[[tuple], T], kind: str
    ) -> ReadResult[T]:
        records, unreadable = [], []
        for row in rows:
            try:
                records.append(build(row))
            except UnreadableRecordError:  # already logged
                unreadable.append(row[0])
        return ReadResult(tuple(records), tuple(unreadable))

    def _rows(self, query: str, parameters: tuple = ()) -> list[tuple]:
        return self._connection().execute(query, parameters).fetchall()

    def _row(self, query: str, kind: str, number: int) -> tuple:
        rows = self._rows(query, (number,))
        if not rows:
            raise NotFoundError(f"There is no {kind} {number}")
        return rows[0]

    @staticmethod
    def _status(conn: sqlite3.Connection, seq: int) -> str:
        row = conn.execute(
            "SELECT status FROM incident WHERE seq = ?", (seq,)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"There is no incident {seq}")
        return row[0]

    def _require_capturing(self, conn: sqlite3.Connection, seq: int) -> None:
        status = self._status(conn, seq)
        if status != "capturing":
            raise TransitionError(f"Incident {seq} is {status}, no longer capturing")

    @staticmethod
    def _linked_event_rows(conn: sqlite3.Connection, seq: int) -> list[tuple]:
        return conn.execute(
            _SELECT_EVENT + " JOIN incident_event ON event_id = id "
            "WHERE incident_seq = ? ORDER BY id",
            (seq,),
        ).fetchall()

    def _link(
        self, conn: sqlite3.Connection, seq: int, event_ids: Iterable[int]
    ) -> None:
        """Link events and refresh the digest of all that are linked."""
        for event_id in event_ids:
            conn.execute(
                "INSERT OR IGNORE INTO incident_event (incident_seq, event_id) "
                "VALUES (?, ?)",
                (seq, event_id),
            )
        events = self._readable(
            self._linked_event_rows(conn, seq), self._event, "event"
        )
        digest = None
        if not events.unreadable and all(e.attrs is not None for e in events.records):
            digest = _sha256(
                _canonical(
                    [
                        {
                            "ts": e.ts,
                            "sensor": e.sensor,
                            "type": e.type,
                            "attrs": e.attrs,
                        }
                        for e in events.records
                    ]
                )
            )
        else:
            log.error("Incident %d has no events digest: attributes are missing", seq)
        conn.execute(
            "UPDATE incident SET events_sha256 = ? WHERE seq = ?", (digest, seq)
        )

    @staticmethod
    def _discard(*paths: Path) -> None:
        for path in paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                log.error("Could not delete %s", path.name)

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
