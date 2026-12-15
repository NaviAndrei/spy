"""Tests for spy/rules.py: load and check the rules file (FR-20, issue 10)."""

from __future__ import annotations

import hashlib

import pytest

from spy import rules
from spy.rules import (
    BUILTIN_RULES,
    LoadResult,
    Matcher,
    RulesError,
    load_rules,
    parse_rules,
)

# The example from SDD section 3.3.
SDD_EXAMPLE = b"""
[[rule]]
id = "input-while-armed"
severity = "high"
match = { type = "input.activity" }
suppress_seconds = 60

[[rule]]
id = "usb-after-unlock"
severity = "high"
sequence = [ { type = "session.unlock" }, { type = "device.arrival" } ]
within_seconds = 120

[[rule]]
id = "new-device"
severity = "medium"
match = { type = "device.arrival" }
allow = { device_id = ["USB\\\\VID_XXXX&PID_XXXX"] }
suppress_seconds = 300
"""

GOOD_ONE = (
    b'[[rule]]\nid = "only"\nseverity = "low"\nmatch = { type = "input.activity" }\n'
)


def rule_text(**changes: str) -> bytes:
    """A one-rule file with the given lines replaced or added."""
    lines = {
        "id": 'id = "r1"',
        "severity": 'severity = "high"',
        "match": 'match = { type = "input.activity" }',
    }
    lines.update(changes)
    return ("[[rule]]\n" + "\n".join(v for v in lines.values() if v) + "\n").encode()


def test_a_valid_file_gives_typed_rules_and_the_file_hash():
    result = parse_rules(SDD_EXAMPLE)

    assert result.sha256 == hashlib.sha256(SDD_EXAMPLE).hexdigest()
    assert not result.builtin
    first, second, third = result.rules
    assert (first.id, first.severity, first.suppress_seconds) == (
        "input-while-armed",
        "high",
        60.0,
    )
    assert first.match == Matcher("input.activity")
    assert second.match is None
    assert second.sequence == (Matcher("session.unlock"), Matcher("device.arrival"))
    assert second.within_seconds == 120.0
    assert third.allow == (("device_id", ("USB\\VID_XXXX&PID_XXXX",)),)


def test_an_attribute_in_a_pattern_is_kept():
    data = rule_text(match='match = { type = "device.arrival", vendor = "acme" }')

    (rule,) = parse_rules(data).rules

    assert rule.match == Matcher("device.arrival", (("vendor", "acme"),))


def test_the_hash_changes_when_one_byte_of_the_file_changes():
    edited = SDD_EXAMPLE.replace(b"XXXX", b"YYXX", 1)

    assert parse_rules(edited).sha256 != parse_rules(SDD_EXAMPLE).sha256


def test_a_file_with_a_byte_order_mark_loads():
    assert parse_rules(b"\xef\xbb\xbf" + GOOD_ONE).rules[0].id == "only"


def test_a_valid_file_replaces_the_previous_rules():
    old = parse_rules(GOOD_ONE)

    result = load_rules(SDD_EXAMPLE, previous=old)

    assert result.error is None
    assert len(result.ruleset.rules) == 3


def test_an_invalid_file_after_a_valid_one_keeps_the_previous_rules():
    old = parse_rules(GOOD_ONE)

    result = load_rules(rule_text(severity='severity = "urgent"'), previous=old)

    assert result.ruleset is old
    assert "rule 1 ('r1')" in result.error
    assert "severity" in result.error


def test_a_broken_toml_error_names_the_line():
    result = load_rules(
        b'[[rule]]\nid = "a"\nseverity = high\n', previous=parse_rules(GOOD_ONE)
    )

    assert "line 3" in result.error
    assert result.ruleset.sha256 == parse_rules(GOOD_ONE).sha256


def test_no_valid_file_at_first_start_uses_the_builtin_rules():
    for data in (None, b"", b"not toml [[", rule_text(severity="")):
        result = load_rules(data)

        assert result.ruleset is BUILTIN_RULES
        assert result.error


def test_the_builtin_rules_are_input_and_unlock_and_have_no_file_hash():
    assert BUILTIN_RULES.builtin
    assert [(r.id, r.match.type) for r in BUILTIN_RULES.rules] == [
        ("input-while-armed", "input.activity"),
        ("unlock-while-armed", "session.unlock"),
    ]


def test_a_missing_file_keeps_the_previous_rules():
    old = parse_rules(GOOD_ONE)

    result = load_rules(None, previous=old)

    assert result == LoadResult(old, "rules file is missing or cannot be read")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (SDD_EXAMPLE + SDD_EXAMPLE, "id is used more than once"),
        (rule_text(extra="color = 1"), "unknown key 'color'"),
        (b"extra = 1\n" + GOOD_ONE, "unknown top-level key 'extra'"),
        (rule_text(id=""), "id must be"),
        (rule_text(id='id = "Has Space"'), "id must be"),
        (rule_text(id="id = 5"), "id must be"),
        (rule_text(severity=""), "severity"),
        (rule_text(severity="severity = 3"), "severity"),
        (rule_text(match=""), "exactly one of 'match' and 'sequence'"),
        (rule_text(extra='sequence = [{ type = "a" }, { type = "b" }]'), "exactly one"),
        (rule_text(match='match = "input.activity"'), "'match' must be a table"),
        (rule_text(match="match = {}"), "needs a text 'type'"),
        (rule_text(match="match = { type = 4 }"), "needs a text 'type'"),
        (rule_text(match='match = { type = "a", n = 4 }'), "must be text"),
        (
            rule_text(extra="suppress_seconds = -1"),
            "'suppress_seconds' must be 0 or more",
        ),
        (
            rule_text(extra='suppress_seconds = "60"'),
            "'suppress_seconds' must be a number",
        ),
        (
            rule_text(extra="suppress_seconds = true"),
            "'suppress_seconds' must be a number",
        ),
        (rule_text(extra="suppress_seconds = nan"), "finite"),
        (rule_text(extra="suppress_seconds = inf"), "finite"),
        (rule_text(extra="suppress_seconds = 86401"), "over 86400"),
        (rule_text(extra="within_seconds = 5"), "only for a 'sequence'"),
        (rule_text(extra='allow = { device_id = "x" }'), "list of 1 to"),
        (rule_text(extra="allow = { device_id = [] }"), "list of 1 to"),
        (rule_text(extra="allow = { device_id = [3] }"), "not text"),
        (rule_text(extra="allow = {}"), "table of lists"),
    ],
)
def test_bad_rules_are_rejected_with_a_message_that_names_the_problem(data, message):
    with pytest.raises(RulesError) as caught:
        parse_rules(data)

    assert message in str(caught.value)


@pytest.mark.parametrize(
    ("steps", "window", "message"),
    [
        ('[{ type = "a" }, { type = "b" }]', "", "needs 'within_seconds'"),
        ('[{ type = "a" }, { type = "b" }]', "within_seconds = 0", "more than 0"),
        ('[{ type = "a" }, { type = "b" }]', "within_seconds = -5", "more than 0"),
        (
            '[{ type = "a" }, { type = "b" }]',
            'within_seconds = "5"',
            "must be a number",
        ),
        ('[{ type = "a" }]', "within_seconds = 5", "2 to 10 patterns"),
        ('{ type = "a" }', "within_seconds = 5", "2 to 10 patterns"),
        (
            "[" + ",".join(['{ type = "a" }'] * 11) + "]",
            "within_seconds = 5",
            "2 to 10",
        ),
        ('[{ type = "a" }, "b"]', "within_seconds = 5", "sequence step 2"),
    ],
)
def test_bad_sequences_are_rejected(steps, window, message):
    data = rule_text(match="", extra=f"sequence = {steps}\n{window}")

    with pytest.raises(RulesError) as caught:
        parse_rules(data)

    assert message in str(caught.value)


def test_allow_is_refused_on_a_sequence_rule():
    data = rule_text(
        match="",
        extra='sequence = [{ type = "a" }, { type = "b" }]\nwithin_seconds = 5\n'
        'allow = { x = ["y"] }',
    )

    with pytest.raises(RulesError, match="only for a 'match' rule"):
        parse_rules(data)


def test_the_error_names_the_rule_that_is_wrong_not_only_the_first():
    data = GOOD_ONE + b'\n[[rule]]\nid = "second"\nseverity = "low"\n'

    with pytest.raises(RulesError) as caught:
        parse_rules(data)

    assert "rule 2 ('second')" in str(caught.value)


def test_a_rule_that_is_not_a_table_is_rejected():
    with pytest.raises(RulesError, match="has no \\[\\[rule\\]\\] entries"):
        parse_rules(b"rule = 5\n")
    with pytest.raises(RulesError, match="must be a \\[\\[rule\\]\\] table"):
        parse_rules(b"rule = [1]\n")


def test_an_empty_file_is_rejected_so_detection_cannot_be_turned_off_by_emptying_it():
    for data in (b"", b"   \n", b"# only a comment\n"):
        with pytest.raises(RulesError, match="no \\[\\[rule\\]\\] entries"):
            parse_rules(data)


def test_a_file_over_the_size_limit_is_rejected_before_it_is_parsed():
    data = GOOD_ONE + b"#" * rules.MAX_FILE_BYTES

    with pytest.raises(RulesError, match="over the 65536 limit"):
        parse_rules(data)


def test_a_file_at_the_size_limit_is_still_parsed():
    data = GOOD_ONE + b"#" * (rules.MAX_FILE_BYTES - len(GOOD_ONE))

    assert len(data) == rules.MAX_FILE_BYTES
    assert parse_rules(data).rules[0].id == "only"


def test_too_many_rules_are_rejected():
    block = '[[rule]]\nid = "r{n}"\nseverity = "low"\nmatch = {{ type = "t" }}\n'
    data = "".join(block.format(n=n) for n in range(rules.MAX_RULES + 1)).encode()
    assert len(data) < rules.MAX_FILE_BYTES

    with pytest.raises(RulesError, match="over the limit of 200"):
        parse_rules(data)


def test_a_value_over_the_text_limit_is_rejected():
    long_text = "x" * (rules.MAX_TEXT_CHARS + 1)

    with pytest.raises(RulesError, match="over 256 characters"):
        parse_rules(rule_text(extra=f'allow = {{ device_id = ["{long_text}"] }}'))


def test_a_file_that_is_not_utf8_is_rejected():
    with pytest.raises(RulesError, match="not valid UTF-8"):
        parse_rules(b"\xff\xfe\x00")


def test_a_deeply_nested_file_is_rejected_not_crashed():
    data = b"x = " + b"[" * 5000 + b"]" * 5000 + b"\n"

    result = load_rules(data)

    assert result.ruleset is BUILTIN_RULES
    assert result.error


def test_a_crafted_id_is_quoted_short_and_without_control_characters_in_the_error():
    data = rule_text(id='id = "' + "a\\n[FAKE LOG LINE]" * 20 + '"')

    result = load_rules(data)

    assert "\n" not in result.error
    assert len(result.error) < 200


def test_rule_text_is_data_and_is_never_evaluated():
    data = rule_text(match="match = { type = \"__import__('os').system('x')\" }")

    (rule,) = parse_rules(data).rules

    assert rule.match.type == "__import__('os').system('x')"
