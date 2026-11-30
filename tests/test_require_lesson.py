"""The Stop hook, run the way Claude Code runs it: JSON in, decision out."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[1] / ".claude" / "hooks" / "require_lesson.py"
OLD, NEW = 1_000_000_000, 1_000_000_100  # file times in seconds


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A committed, clean project with one module and the ignore line."""
    # This machine's git settings and any outer repository must not matter.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "test")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "test@example.invalid")
    root = tmp_path / "repo"
    (root / "spy").mkdir(parents=True)
    (root / "spy" / "app.py").write_text("x = 1\n")
    (root / ".gitignore").write_text("docs/lessons/\n")
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "start")
    return root


def change_code(repo, name="spy/app.py", when=NEW):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x = 2\n")
    os.utime(path, (when, when))


def write_lesson(repo, when):
    path = repo / "docs" / "lessons" / "2026-11-30-example.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# Lesson\n")
    os.utime(path, (when, when))


def run_hook(project, stdin='{"stop_hook_active": false}', *, use_env=True):
    env = dict(os.environ)
    env.pop("CLAUDE_PROJECT_DIR", None)
    if use_env:
        env["CLAUDE_PROJECT_DIR"] = str(project)
    done = subprocess.run(
        [sys.executable, str(HOOK)],
        input=stdin.encode("utf-8"),
        capture_output=True,
        env=env,
        cwd=project.parent if use_env else project,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.decode(), done.stderr.decode()


def assert_blocks(result):
    decision = json.loads(result[0])
    assert decision["decision"] == "block"
    assert ".claude/skills/lesson/SKILL.md" in decision["reason"]


def test_active_stop_hook_is_not_blocked_again(repo):
    change_code(repo)
    assert run_hook(repo, '{"stop_hook_active": true}') == ("", "")


def test_unchanged_code_allows_stop(repo):
    (repo / "notes.py").write_text("outside spy\n")
    (repo / "spy" / "readme.txt").write_text("not code\n")
    assert run_hook(repo) == ("", "")


def test_changed_code_without_a_lesson_blocks(repo):
    change_code(repo)
    assert_blocks(run_hook(repo))


def test_new_file_in_a_new_folder_blocks(repo):
    change_code(repo, "spy/extra/new.py")
    assert_blocks(run_hook(repo))


def test_lesson_older_than_the_code_blocks(repo):
    change_code(repo, when=NEW)
    write_lesson(repo, when=OLD)
    assert_blocks(run_hook(repo))


def test_lesson_must_be_newer_than_the_newest_changed_file(repo):
    change_code(repo, when=OLD - 10)
    write_lesson(repo, when=OLD)
    change_code(repo, "spy/later.py", when=NEW)
    assert_blocks(run_hook(repo))


@pytest.mark.parametrize("lesson_time", [NEW, NEW + 10])
def test_fresh_ignored_lesson_allows_stop(repo, lesson_time):
    change_code(repo, when=NEW)
    write_lesson(repo, when=lesson_time)
    assert run_hook(repo) == ("", "")


def test_lessons_missing_from_gitignore_blocks(repo):
    (repo / ".gitignore").write_text("*.pyc\n")
    change_code(repo, when=OLD)
    write_lesson(repo, when=NEW)
    assert_blocks(run_hook(repo))


def test_non_ascii_message_is_still_checked(repo):
    change_code(repo)
    payload = {"last_assistant_message": "café č →"}
    assert_blocks(run_hook(repo, json.dumps(payload, ensure_ascii=False)))


def test_working_directory_is_used_without_the_variable(repo):
    change_code(repo)
    assert_blocks(run_hook(repo, use_env=False))


@pytest.mark.parametrize("stdin", ["", "not json", "[]"])
def test_malformed_input_allows_stop_with_a_note(repo, stdin):
    change_code(repo)
    out, err = run_hook(repo, stdin)
    assert out == ""
    assert "not checked" in err


def test_git_failure_allows_stop_with_a_note(repo, tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    out, err = run_hook(plain)
    assert out == ""
    assert "not checked" in err
