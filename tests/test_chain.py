"""Tests for spy.chain: fixed vectors, falsification and edge cases (FR-21)."""

from __future__ import annotations

import dataclasses
import hashlib

import pytest

from spy.chain import (
    CHAIN_FORMAT_VERSION,
    GENESIS_HASH,
    ChainFormatError,
    ChainRecord,
    canonical_bytes,
    compute_hash,
    verify_chain,
)

A = "a" * 64
B = "b" * 64
C = "c" * 64
D = "d" * 64

# Fixed vectors: the exact bytes and the SHA-256 of those bytes, written out by
# hand so a change in the format or in the library cannot pass unnoticed.
VECTOR_WITH_EVIDENCE = (
    b'{"created_ts":1700000000000,"details_sha256":"'
    + A.encode()
    + b'","events_sha256":"'
    + B.encode()
    + b'","evidence_sha256":"'
    + C.encode()
    + b'","prev_hash":"","rule_id":"R-01","seq":1,"severity":"high","v":1}'
)
HASH_WITH_EVIDENCE = "27105245d1e7f5c4b69a82f90ac8ae5663c273ea04c022bbfa5d4992f42b5dd2"

VECTOR_NO_EVIDENCE = (
    b'{"created_ts":1700000000000,"details_sha256":"'
    + A.encode()
    + b'","events_sha256":"'
    + B.encode()
    + b'","evidence_sha256":null,"prev_hash":"","rule_id":"R-01","seq":1,'
    b'"severity":"high","v":1}'
)
HASH_NO_EVIDENCE = "79a675a4b2a922e4c31b14da367c3eafe7aad34566ad6e061823f070ff353522"

NON_ASCII_RULE = "R-ünï-日本"


def make(seq=1, prev=GENESIS_HASH, evidence=C, rule="R-01", ts=1700000000000):
    record = ChainRecord(seq, ts, rule, "high", A, B, evidence, prev)
    return dataclasses.replace(record, hash=compute_hash(record))


def build(n):
    records = []
    prev = GENESIS_HASH
    for seq in range(1, n + 1):
        record = make(
            seq, prev, evidence=None if seq % 3 == 0 else C, ts=1700000000000 + seq
        )
        records.append(record)
        prev = record.hash
    return records


def edited(record, **changes):
    """A copy with fields changed but the recorded hash left as it was."""
    return dataclasses.replace(record, **changes)


# --- format and vectors -----------------------------------------------------


def test_constants():
    assert CHAIN_FORMAT_VERSION == 1
    assert GENESIS_HASH == ""


def test_vector_with_evidence():
    record = make()
    assert canonical_bytes(record) == VECTOR_WITH_EVIDENCE
    assert compute_hash(record) == HASH_WITH_EVIDENCE
    assert hashlib.sha256(VECTOR_WITH_EVIDENCE).hexdigest() == HASH_WITH_EVIDENCE


def test_vector_without_evidence_hashes_null():
    record = make(evidence=None)
    assert canonical_bytes(record) == VECTOR_NO_EVIDENCE
    assert compute_hash(record) == HASH_NO_EVIDENCE
    assert hashlib.sha256(VECTOR_NO_EVIDENCE).hexdigest() == HASH_NO_EVIDENCE


def test_non_ascii_is_written_as_utf8_not_escaped():
    data = canonical_bytes(make(rule=NON_ASCII_RULE))
    assert NON_ASCII_RULE.encode("utf-8") in data
    assert b"\\u" not in data
    assert compute_hash(make(rule=NON_ASCII_RULE)) == hashlib.sha256(data).hexdigest()
    assert compute_hash(make(rule=NON_ASCII_RULE)) != compute_hash(make())


def test_hash_ignores_the_recorded_hash_field():
    record = make()
    assert compute_hash(edited(record, hash="zzz")) == record.hash


def test_hash_is_lowercase_hex_of_64_characters():
    digest = compute_hash(make())
    assert len(digest) == 64
    assert digest == digest.lower()
    int(digest, 16)


def test_every_chained_field_changes_the_hash():
    base = make()
    for change in (
        {"seq": 2},
        {"created_ts": base.created_ts + 1},
        {"rule_id": "R-02"},
        {"severity": "low"},
        {"details_sha256": D},
        {"events_sha256": D},
        {"evidence_sha256": D},
        {"evidence_sha256": None},
        {"prev_hash": D},
    ):
        assert compute_hash(edited(base, **change)) != base.hash, change


# --- explicit rejections ----------------------------------------------------


@pytest.mark.parametrize("version", [0, 2, "1", None, True, 1.0])
def test_unknown_format_version_is_rejected(version):
    with pytest.raises(ChainFormatError):
        canonical_bytes(edited(make(), v=version))


@pytest.mark.parametrize("ts", [1700000000.5, "1700000000000", None, True])
def test_non_integer_created_ts_is_rejected(ts):
    with pytest.raises(ChainFormatError):
        canonical_bytes(edited(make(), created_ts=ts))


@pytest.mark.parametrize("seq", [1.0, "1", None, True])
def test_non_integer_seq_is_rejected(seq):
    with pytest.raises(ChainFormatError):
        canonical_bytes(edited(make(), seq=seq))


@pytest.mark.parametrize(
    "field", ["rule_id", "severity", "details_sha256", "prev_hash"]
)
def test_non_text_field_is_rejected(field):
    with pytest.raises(ChainFormatError):
        canonical_bytes(edited(make(), **{field: None}))


@pytest.mark.parametrize("field", ["events_sha256", "evidence_sha256"])
def test_non_text_digest_is_rejected(field):
    with pytest.raises(ChainFormatError):
        canonical_bytes(edited(make(), **{field: 5}))


def test_missing_events_digest_is_hashed_as_null():
    record = edited(make(), events_sha256=None)
    assert b'"events_sha256":null' in canonical_bytes(record)


def test_records_are_immutable():
    with pytest.raises(dataclasses.FrozenInstanceError):
        make().seq = 9


# --- verification -----------------------------------------------------------


def test_empty_chain_is_valid():
    result = verify_chain([])
    assert result.ok and result.checked == 0 and result.first_broken_seq is None


def test_empty_chain_with_start_head_is_valid():
    assert verify_chain([], expected_head=(0, GENESIS_HASH)).ok


def test_empty_chain_fails_when_a_head_was_expected():
    result = verify_chain([], expected_head=(3, A))
    assert not result.ok and result.first_broken_seq == 3


def test_single_record_chain_is_valid():
    record = make()
    result = verify_chain([record], expected_head=(1, record.hash))
    assert result.ok and result.checked == 1


def test_first_record_must_start_from_genesis():
    first = make(prev=A)
    result = verify_chain([first])
    assert not result.ok and result.first_broken_seq == 1


def test_accepts_any_iterable():
    assert verify_chain(iter(build(3))).checked == 3


def test_falsification_edit_and_deletion_are_both_detected():
    chain = build(10)

    # One record edited, its recorded hash left alone: named at the edit.
    tampered = list(chain)
    tampered[3] = edited(tampered[3], rule_id="R-99")
    result = verify_chain(tampered)
    assert not result.ok and result.first_broken_seq == 4

    # Another record deleted: named at the record after the gap.
    deleted = chain[:6] + chain[7:]
    result = verify_chain(deleted)
    assert not result.ok and result.first_broken_seq == 8

    # Both together: the lower seq is reported first.
    both = list(tampered)
    del both[6]
    assert verify_chain(both).first_broken_seq == 4

    assert verify_chain(chain).ok


def test_edit_with_recomputed_hash_breaks_the_next_link():
    chain = build(5)
    forged = dataclasses.replace(chain[1], rule_id="R-99")
    forged = dataclasses.replace(forged, hash=compute_hash(forged))
    result = verify_chain([chain[0], forged, *chain[2:]])
    assert not result.ok and result.first_broken_seq == 3


def test_a_whole_rewritten_chain_passes_without_an_expected_head():
    # Detection, not prevention: only an outside copy of the head exposes this.
    original = build(4)
    rewritten, prev = [], GENESIS_HASH
    for r in original:
        r = dataclasses.replace(r, rule_id="R-77", prev_hash=prev, hash="")
        r = dataclasses.replace(r, hash=compute_hash(r))
        rewritten.append(r)
        prev = r.hash
    assert verify_chain(rewritten).ok
    head = (original[-1].seq, original[-1].hash)
    assert not verify_chain(rewritten, expected_head=head).ok


def test_evidence_digest_changed_from_none_to_value_is_detected():
    chain = build(3)
    assert chain[2].evidence_sha256 is None
    tampered = [*chain[:2], edited(chain[2], evidence_sha256=C)]
    result = verify_chain(tampered)
    assert not result.ok and result.first_broken_seq == 3


def test_evidence_digest_changed_from_value_to_none_is_detected():
    chain = build(3)
    tampered = [edited(chain[0], evidence_sha256=None), *chain[1:]]
    result = verify_chain(tampered)
    assert not result.ok and result.first_broken_seq == 1


def test_oldest_records_removed_by_retention_still_pass():
    chain = build(10)
    retained = chain[4:]
    result = verify_chain(retained)
    assert result.ok and result.checked == 6
    assert verify_chain(retained, expected_head=(10, chain[-1].hash)).ok


def test_edit_inside_a_pruned_chain_is_still_detected():
    retained = build(10)[4:]
    retained[2] = edited(retained[2], severity="low")
    assert verify_chain(retained).first_broken_seq == 7


def test_newest_removed_passes_without_head_and_fails_with_it():
    chain = build(10)
    head = (10, chain[-1].hash)
    shortened = chain[:7]
    assert verify_chain(shortened).ok
    result = verify_chain(shortened, expected_head=head)
    assert not result.ok and result.first_broken_seq == 10


def test_expected_head_with_wrong_hash_fails():
    chain = build(3)
    assert not verify_chain(chain, expected_head=(3, D)).ok


def test_out_of_order_records_are_detected():
    chain = build(4)
    result = verify_chain([chain[0], chain[2], chain[1], chain[3]])
    assert not result.ok and result.first_broken_seq == 3


def test_unknown_version_in_a_stored_record_is_reported_not_raised():
    chain = build(3)
    tampered = [chain[0], edited(chain[1], v=2), chain[2]]
    result = verify_chain(tampered)
    assert not result.ok and result.first_broken_seq == 2
    assert "version" in result.reason


def test_non_ascii_chain_verifies():
    first = make(rule=NON_ASCII_RULE)
    second = make(2, first.hash, rule=NON_ASCII_RULE)
    assert verify_chain([first, second]).ok
