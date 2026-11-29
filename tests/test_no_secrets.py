"""Fail if a credential-shaped value is in a file that is, or could be, committed.

Pattern matching only: it never reads the real config.toml, which is
git-ignored. It checks the working tree, not git history.
"""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Documented placeholder and the dummy used by the config tests.
ALLOWED = {"xxxx xxxx xxxx xxxx", "abcd efgh ijkl mnop"}
TEMPLATE = re.compile(r"[{]\w+[}]")  # an f-string field, not a value

NAMES = r"(?:password|passwd|secret|token|api[_-]?key)"
PATTERNS = [
    # Gmail app password as Google shows it: four groups of four letters.
    re.compile(r"""["']([a-z]{4}(?: [a-z]{4}){3})["']"""),
    # The same without spaces, quoted or not (.env style).
    re.compile(rf"""(?i:{NAMES})["']?\s*[:=]\s*["']?([a-z]{{16}})\b"""),
    # Any longer quoted literal assigned to a credential-like name.
    re.compile(rf"""(?i:{NAMES})["']?\s*[:=]\s*["']([^"'\n]{{8,}})["']"""),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}|AKIA[0-9A-Z]{16})\b"),
]


def findings(text: str) -> list[int]:
    """Line numbers holding something credential-shaped. Values are not returned,
    so a failing test cannot print them."""
    return [
        number
        for number, line in enumerate(text.splitlines(), 1)
        if any(
            match.group(1) not in ALLOWED and not TEMPLATE.fullmatch(match.group(1))
            for pattern in PATTERNS
            for match in pattern.finditer(line)
        )
    ]


def committable_files() -> list[Path]:
    """Tracked files plus untracked ones that are not ignored."""
    try:
        listing = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    return [ROOT / name for name in listing.decode("utf-8").split("\0") if name]


def test_no_credentials_in_committable_files():
    hits = []
    for path in committable_files():
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            hits += [f"{path.relative_to(ROOT)}:{line}" for line in findings(text)]
    assert hits == []


# Built by concatenation so this file does not flag itself.
PLANTED = [
    'app_password = "' + "qwer tyui " + "opas dfgh" + '"',
    "APP_PASSWORD=" + "qwertyuiopasdfgh",
    '{"api_key": "' + "k9" * 10 + '"}',
    "-----BEGIN " + "RSA PRIVATE KEY-----",
    "ghp_" + "a1" * 18,
]


@pytest.mark.parametrize("line", PLANTED)
def test_planted_credential_is_detected(line):
    assert findings("harmless\n" + line) == [2]


def test_placeholders_and_code_are_not_flagged():
    assert findings('app_password = "xxxx xxxx xxxx xxxx"') == []
    assert findings('app_password = email_raw.get("app_password", "").strip()') == []


def test_real_config_files_are_git_ignored():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"config.toml", "state.json", "*.png"} <= set(ignored)
