"""Detection rules: parse and check the rules file (FR-20, SDD sections 3.3, 3.6).

Pure functions only: no files, no clock, no logging. The caller reads the file
and passes its bytes. A rule is data and is never run as code. This module
does not match events to rules or correlate them (issue 19), and it does not
watch the file for changes (issue 11).

`load_rules` never raises for a bad file. A bad file keeps the rules that were
active before, or the built-in rules at first start, and says what was wrong.
The rule-file hash is returned so the caller can record it and notice an edit
that hides a device (T-15).
"""

from __future__ import annotations

import hashlib
import math
import re
import tomllib
from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high")

# Limits so a huge or odd file has a defined result instead of a slow start.
MAX_FILE_BYTES = 64 * 1024
MAX_RULES = 200
MAX_WINDOW_SECONDS = 86_400
MAX_SEQUENCE_STEPS = 10
MAX_ALLOW_VALUES = 1_000
MAX_TEXT_CHARS = 256

_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_RULE_KEYS = {
    "id",
    "severity",
    "match",
    "sequence",
    "within_seconds",
    "suppress_seconds",
    "allow",
}


class RulesError(ValueError):
    """The rules file is not valid. The message names the line or the rule."""


@dataclass(frozen=True)
class Matcher:
    """One event pattern: an event `type` plus attribute values that must be
    equal. Values are compared as text."""

    type: str
    attrs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Rule:
    """One checked rule. Exactly one of `match` and `sequence` is set."""

    id: str
    severity: str
    match: Matcher | None = None
    sequence: tuple[Matcher, ...] = ()
    within_seconds: float | None = None
    suppress_seconds: float = 0.0
    allow: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class RuleSet:
    """The rules in force. `sha256` is the hash of the file they came from,
    or None for the built-in rules."""

    rules: tuple[Rule, ...]
    sha256: str | None = None

    @property
    def builtin(self) -> bool:
        return self.sha256 is None


@dataclass(frozen=True)
class LoadResult:
    """`ruleset` is what to use now. `error` is set when the file was
    rejected; `ruleset` is then the previous set or the built-in rules."""

    ruleset: RuleSet
    error: str | None = None


# Used when no valid file has ever loaded: input while armed, and an unlock
# while armed (SDD section 3.6).
BUILTIN_RULES = RuleSet(
    rules=(
        Rule(
            id="input-while-armed",
            severity="high",
            match=Matcher("input.activity"),
            suppress_seconds=60.0,
        ),
        Rule(
            id="unlock-while-armed",
            severity="high",
            match=Matcher("session.unlock"),
            suppress_seconds=60.0,
        ),
    )
)


def parse_rules(data: bytes) -> RuleSet:
    """Check a rules file and return its rules with the file hash.

    Raises `RulesError` for anything wrong: too large, not UTF-8, not TOML,
    no rules, an unknown key, a wrong type, a negative window or a repeated id.
    """
    if len(data) > MAX_FILE_BYTES:
        raise RulesError(
            f"rules file is {len(data)} bytes, over the {MAX_FILE_BYTES} limit"
        )
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RulesError("rules file is not valid UTF-8") from error
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise RulesError(f"rules file is not valid TOML: {error}") from error
    except RecursionError as error:
        raise RulesError("rules file is nested too deeply") from error

    unknown = sorted(set(document) - {"rule"})
    if unknown:
        raise RulesError(
            f"unknown top-level key {_show(unknown[0])}; only [[rule]] is allowed"
        )
    entries = document.get("rule")
    if not isinstance(entries, list) or not entries:
        raise RulesError("rules file has no [[rule]] entries")
    if len(entries) > MAX_RULES:
        raise RulesError(f"{len(entries)} rules, over the limit of {MAX_RULES}")

    rules: list[Rule] = []
    seen: set[str] = set()
    for index, entry in enumerate(entries, start=1):
        rule = _check_rule(entry, index)
        if rule.id in seen:
            raise RulesError(
                f"rule {index} ({_show(rule.id)}): id is used more than once"
            )
        seen.add(rule.id)
        rules.append(rule)
    return RuleSet(tuple(rules), hashlib.sha256(data).hexdigest())


def load_rules(data: bytes | None, previous: RuleSet | None = None) -> LoadResult:
    """Return the rules to use for this file content.

    `data` is the file's bytes, or None when the file is missing or cannot be
    read. A good file replaces `previous`. A bad or missing one keeps
    `previous` if there is one, otherwise the built-in rules.
    """
    fallback = previous if previous is not None else BUILTIN_RULES
    if data is None:
        return LoadResult(fallback, "rules file is missing or cannot be read")
    try:
        return LoadResult(parse_rules(data))
    except RulesError as error:
        return LoadResult(fallback, str(error))


def _check_rule(entry: object, index: int) -> Rule:
    if not isinstance(entry, dict):
        raise RulesError(f"rule {index}: must be a [[rule]] table")
    name = f"rule {index}"
    raw_id = entry.get("id")
    if isinstance(raw_id, str):
        name = f"rule {index} ({_show(raw_id)})"
    if not isinstance(raw_id, str) or not _ID_PATTERN.fullmatch(raw_id):
        raise RulesError(
            f"{name}: id must be 1 to 64 characters of a-z, 0-9, '-' or '_'"
        )

    unknown = sorted(set(entry) - _RULE_KEYS)
    if unknown:
        raise RulesError(f"{name}: unknown key {_show(unknown[0])}")

    severity = entry.get("severity")
    if severity not in SEVERITIES:
        raise RulesError(f"{name}: severity must be one of {', '.join(SEVERITIES)}")

    has_match = "match" in entry
    has_sequence = "sequence" in entry
    if has_match == has_sequence:
        raise RulesError(f"{name}: needs exactly one of 'match' and 'sequence'")

    match: Matcher | None = None
    sequence: tuple[Matcher, ...] = ()
    within: float | None = None
    if has_match:
        if "within_seconds" in entry:
            raise RulesError(f"{name}: 'within_seconds' is only for a 'sequence'")
        match = _check_matcher(entry["match"], name, "match")
    else:
        steps = entry["sequence"]
        if not isinstance(steps, list) or not 2 <= len(steps) <= MAX_SEQUENCE_STEPS:
            raise RulesError(
                f"{name}: 'sequence' must be a list of 2 to {MAX_SEQUENCE_STEPS} patterns"
            )
        sequence = tuple(
            _check_matcher(step, name, f"sequence step {number}")
            for number, step in enumerate(steps, start=1)
        )
        if "within_seconds" not in entry:
            raise RulesError(f"{name}: a 'sequence' needs 'within_seconds'")
        within = _check_seconds(
            entry["within_seconds"], name, "within_seconds", minimum_open=True
        )

    suppress = 0.0
    if "suppress_seconds" in entry:
        suppress = _check_seconds(entry["suppress_seconds"], name, "suppress_seconds")

    allow: tuple[tuple[str, tuple[str, ...]], ...] = ()
    if "allow" in entry:
        if not has_match:
            raise RulesError(f"{name}: 'allow' is only for a 'match' rule")
        allow = _check_allow(entry["allow"], name)

    return Rule(raw_id, severity, match, sequence, within, suppress, allow)


def _check_matcher(value: object, name: str, where: str) -> Matcher:
    if not isinstance(value, dict):
        raise RulesError(
            f"{name}: '{where}' must be a table such as {{ type = \"input.activity\" }}"
        )
    kind = value.get("type")
    if not isinstance(kind, str) or not kind or len(kind) > MAX_TEXT_CHARS:
        raise RulesError(f"{name}: '{where}' needs a text 'type'")
    attrs = []
    for key in sorted(value):
        if key == "type":
            continue
        _check_text(key, name, where)
        if not isinstance(value[key], str):
            raise RulesError(f"{name}: '{where}' value for {_show(key)} must be text")
        _check_text(value[key], name, where)
        attrs.append((key, value[key]))
    return Matcher(kind, tuple(attrs))


def _check_allow(value: object, name: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not isinstance(value, dict) or not value:
        raise RulesError(f"{name}: 'allow' must be a table of lists of text")
    allow = []
    for key in sorted(value):
        _check_text(key, name, "allow")
        items = value[key]
        if not isinstance(items, list) or not items or len(items) > MAX_ALLOW_VALUES:
            raise RulesError(
                f"{name}: 'allow' entry {_show(key)} must be a list of 1 to "
                f"{MAX_ALLOW_VALUES} text values"
            )
        for item in items:
            if not isinstance(item, str):
                raise RulesError(
                    f"{name}: 'allow' entry {_show(key)} has a value that is not text"
                )
            _check_text(item, name, "allow")
        allow.append((key, tuple(items)))
    return tuple(allow)


def _check_text(text: str, name: str, where: str) -> None:
    if len(text) > MAX_TEXT_CHARS:
        raise RulesError(
            f"{name}: a value in '{where}' is over {MAX_TEXT_CHARS} characters"
        )


def _check_seconds(
    value: object, name: str, key: str, minimum_open: bool = False
) -> float:
    # bool is a subclass of int in Python, so it is refused first.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RulesError(f"{name}: '{key}' must be a number")
    if not math.isfinite(value):
        raise RulesError(f"{name}: '{key}' must be a finite number")
    if value < 0 or (minimum_open and value == 0):
        word = "more than 0" if minimum_open else "0 or more"
        raise RulesError(f"{name}: '{key}' must be {word}")
    if value > MAX_WINDOW_SECONDS:
        raise RulesError(f"{name}: '{key}' is over {MAX_WINDOW_SECONDS} seconds")
    return float(value)


def _show(text: object) -> str:
    """Quote a value from the file for an error message, shortened, with
    control characters escaped, so a crafted key cannot fill or forge a log."""
    shown = repr(str(text))
    return shown if len(shown) <= 66 else shown[:63] + "..'"
