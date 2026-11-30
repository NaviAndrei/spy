"""Stop hook: ask for a learning note when code under spy/ has changed.

Printing a "block" decision keeps Claude working. Anything unexpected lets the
session stop, with a note on stderr, so the hook can never lock it out.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

REASON = (
    "Code under spy/ changed without a fresh learning doc in docs/lessons/ "
    "(or docs/lessons/ is missing from .gitignore). Ensure docs/lessons/ is in "
    ".gitignore and write a lesson following .claude/skills/lesson/SKILL.md "
    "before stopping."
)
IGNORE_LINES = {"docs/lessons/", "docs/lessons", "/docs/lessons/", "/docs/lessons"}


def changed_code(project: Path) -> list[Path]:
    """Modified or untracked .py files under spy/. Deleted files are left out."""
    # -z keeps unusual names intact; "all" lists the files inside new folders.
    done = subprocess.run(
        [
            "git",
            "--no-optional-locks",
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=all",
            "--",
            "spy",
        ],
        cwd=project,
        capture_output=True,
        check=True,
        timeout=10,
    )
    entries = iter(done.stdout.split(b"\0"))
    found = []
    for entry in entries:
        if not entry:
            continue
        status, name = entry[:2], entry[3:].decode("utf-8", "surrogateescape")
        if b"R" in status or b"C" in status:
            next(entries, None)  # the old name follows as its own entry
        if name.endswith(".py") and (project / name).is_file():
            found.append(project / name)
    return found


def lessons_are_ignored(project: Path) -> bool:
    try:
        text = (project / ".gitignore").read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return False
    return any(line.rstrip() in IGNORE_LINES for line in text.splitlines())


def has_lesson_since(project: Path, when: float) -> bool:
    # Read the folder itself: git does not report ignored files.
    lessons = (project / "docs" / "lessons").glob("*.md")
    return any(lesson.stat().st_mtime >= when for lesson in lessons)


def main() -> int:
    try:
        # Bytes, not text: the Windows code page cannot read every UTF-8 message.
        payload = json.loads(sys.stdin.buffer.read())
        if payload.get("stop_hook_active"):
            return 0  # already continuing because of a hook; don't loop
        project = Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        code = changed_code(project)
        if not code:
            return 0
        newest = max(path.stat().st_mtime for path in code)
        if not (lessons_are_ignored(project) and has_lesson_since(project, newest)):
            print(json.dumps({"decision": "block", "reason": REASON}))
    except Exception as e:  # noqa: BLE001 - a broken hook must not block
        print(f"require_lesson: not checked ({type(e).__name__})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
