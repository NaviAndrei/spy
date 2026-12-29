"""The evidence chain: a SHA-256 hash over each sealed incident and the hash of
the one before it, so an edit or a removal shows up when the chain is checked.

Pure functions only: no files, no database, no logging. Storing the hashes is
`spy/store.py`'s job. The chain detects changes; it does not prevent them, and
code running as the same user can rewrite every record and every hash. Only a
hash kept somewhere else, such as one already emailed, exposes that.

Format version 1 (SDD section 3.2): the hash is SHA-256 over the UTF-8 JSON of
{v, seq, created_ts, rule_id, severity, details_sha256, events_sha256,
evidence_sha256, prev_hash}, with sorted keys, no spaces and no ASCII escaping.
`created_ts` is an integer in epoch milliseconds. A missing screenshot digest
is the JSON `null`. Status, verdict and note are not chained.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass

CHAIN_FORMAT_VERSION = 1

# The hash before the first incident. An empty string, matching the starting
# `chain_head_hash` in spy/store.py; the design does not define another value.
GENESIS_HASH = ""


class ChainFormatError(ValueError):
    """A record cannot be hashed: unknown format version or a wrong field type."""


@dataclass(frozen=True)
class ChainRecord:
    """One sealed incident. `hash` is the recorded value being checked; it is
    not an input to `compute_hash`."""

    seq: int
    created_ts: int
    rule_id: str
    severity: str
    details_sha256: str
    events_sha256: str | None
    evidence_sha256: str | None
    prev_hash: str
    hash: str = ""
    v: int = CHAIN_FORMAT_VERSION


@dataclass(frozen=True)
class ChainVerificationResult:
    """`first_broken_seq` is the lowest seq where a problem was found. For a
    removed record that is the record after the gap; for a missing newest
    record it is the seq the expected head names."""

    ok: bool
    checked: int
    first_broken_seq: int | None = None
    reason: str | None = None


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_text(name: str, value: object) -> None:
    if not isinstance(value, str):
        raise ChainFormatError(f"{name} must be text")


def canonical_bytes(record: ChainRecord) -> bytes:
    """The exact bytes that are hashed. Raises ChainFormatError for an unknown
    format version or a field of the wrong type."""
    if not _is_int(record.v) or record.v != CHAIN_FORMAT_VERSION:
        raise ChainFormatError(f"unknown chain format version: {record.v!r}")
    if not _is_int(record.seq):
        raise ChainFormatError("seq must be an integer")
    if not _is_int(record.created_ts):
        raise ChainFormatError("created_ts must be an integer in epoch milliseconds")
    for name in ("rule_id", "severity", "details_sha256", "prev_hash"):
        _require_text(name, getattr(record, name))
    # A digest is null when its content could not be kept (SDD section 3.2).
    for name in ("events_sha256", "evidence_sha256"):
        if getattr(record, name) is not None:
            _require_text(name, getattr(record, name))
    body = {
        "v": record.v,
        "seq": record.seq,
        "created_ts": record.created_ts,
        "rule_id": record.rule_id,
        "severity": record.severity,
        "details_sha256": record.details_sha256,
        "events_sha256": record.events_sha256,
        "evidence_sha256": record.evidence_sha256,
        "prev_hash": record.prev_hash,
    }
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def compute_hash(record: ChainRecord) -> str:
    """Lowercase hex SHA-256 of the record's canonical bytes."""
    return hashlib.sha256(canonical_bytes(record)).hexdigest()


def _broken(checked: int, seq: int, reason: str) -> ChainVerificationResult:
    return ChainVerificationResult(False, checked, seq, reason)


def verify_chain(
    records: Iterable[ChainRecord],
    expected_head: tuple[int, str] | None = None,
) -> ChainVerificationResult:
    """Check an ordered list of records, oldest first.

    Each record's recorded hash must match its recomputed hash, and each must
    follow the one before it by one seq and by `prev_hash`. A list that starts
    at seq 1 must start from GENESIS_HASH; one that starts later (older records
    expired by retention) is trusted from its first record's `prev_hash`.

    With `expected_head` (the newest seq and hash, for example from an emailed
    notice) the last record must match it, which also exposes removed newest
    records. Without it, removal of the newest records cannot be seen. An empty
    list is valid only if no head beyond the start is expected.
    """
    previous: ChainRecord | None = None
    checked = 0
    for record in records:
        checked += 1
        seq = record.seq
        try:
            recomputed = compute_hash(record)
        except ChainFormatError as e:
            return _broken(checked, seq, str(e))
        if recomputed != record.hash:
            return _broken(checked, seq, "the record does not match its hash")
        if previous is None:
            if seq == 1 and record.prev_hash != GENESIS_HASH:
                return _broken(
                    checked, seq, "the first record does not start the chain"
                )
        else:
            if seq != previous.seq + 1:
                return _broken(checked, seq, "a record is missing before this one")
            if record.prev_hash != previous.hash:
                return _broken(
                    checked, seq, "the link to the previous record is broken"
                )
        previous = record

    if expected_head is not None:
        head_seq, head_hash = expected_head
        if previous is None:
            if (head_seq, head_hash) != (0, GENESIS_HASH):
                return _broken(0, head_seq, "the expected newest record is missing")
        elif (previous.seq, previous.hash) != (head_seq, head_hash):
            return _broken(
                checked, head_seq, "the newest record differs from the expected one"
            )
    return ChainVerificationResult(True, checked)
