"""Fail when a core module has less than 80% line coverage (NFR-16).

Run after ``pytest --cov=spy --cov-report=json``. A core module is checked once
its file exists. A module that exists but is missing from the report counts as
0%, so it cannot escape the gate by never being imported.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CORE_MODULES = ("spy/store.py", "spy/chain.py", "spy/rules.py")
THRESHOLD = 80.0


def check(report: dict, root: Path, threshold: float = THRESHOLD) -> list[str]:
    """Return one failure message per core module below the threshold."""
    covered = {
        name.replace("\\", "/"): data["summary"]["percent_covered"]
        for name, data in report.get("files", {}).items()
    }
    failures = []
    for module in CORE_MODULES:
        if not (root / module).is_file():
            print(f"{module}: not present yet, not checked")
            continue
        percent = covered.get(module, 0.0)
        print(f"{module}: {percent:.1f}% (minimum {threshold:.0f}%)")
        if percent < threshold:
            failures.append(f"{module} is at {percent:.1f}%, below {threshold:.0f}%")
    return failures


def main(argv: list[str]) -> int:
    report_path = Path(argv[1]) if len(argv) > 1 else Path("coverage.json")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    failures = check(report, Path.cwd())
    for message in failures:
        print(f"FAIL: {message}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
