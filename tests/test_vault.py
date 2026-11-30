"""FR-14: the App Password is stored encrypted and never shown."""

import argparse
import getpass
import logging
import subprocess
import sys
from pathlib import Path

import pytest

import spy.__main__ as cli
import spy.tray
from spy import vault
from spy.config import (
    ENCRYPTED,
    PLAIN_TEXT,
    ConfigError,
    default_config_path,
    load_config,
    password_status,
    remove_plaintext_password,
)

# Built from parts so that no scanner takes them for real credentials.
OLD = "dummy-" + "old-value"
NEW = "dummy-" + "new-value"
KEY = "app_password"


def config_text(password: str | None = OLD) -> str:
    line = "" if password is None else f'{KEY} = "{password}"   # from Google\n'
    return (
        "# my settings\n[email]\n"
        'sender = "a@example.com"\n' + line + 'recipient = "b@example.com"\n\n'
        "[alert]\ncooldown_seconds = 30\n"
    )


def write_config(text: str) -> Path:
    path = default_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


@pytest.fixture(autouse=True)
def no_config_in_working_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


def answers(monkeypatch, *replies):
    remaining = list(replies)
    monkeypatch.setattr("builtins.input", lambda _prompt: remaining.pop(0))
    return remaining


def typed(monkeypatch, value, *, console=True):
    monkeypatch.setattr(
        sys, "stdin", type("In", (), {"isatty": lambda self: console})()
    )
    monkeypatch.setattr(getpass, "getpass", lambda _prompt: value)


def printed(capsys) -> str:
    out, err = capsys.readouterr()
    assert OLD not in out + err
    assert NEW not in out + err
    return out + err


# --- the store ---


def test_stored_password_reads_back_and_is_not_readable_on_disk():
    assert vault.load() is None

    path = vault.store(NEW)

    assert vault.load() == NEW
    assert NEW.encode() not in path.read_bytes()
    assert [p.name for p in path.parent.iterdir()] == [vault.FILE_NAME]


def test_damaged_store_is_refused():
    vault.store(NEW).write_bytes(b"not a blob")

    with pytest.raises(vault.VaultError, match="cannot decrypt"):
        vault.load()


def test_failed_encryption_writes_nothing(monkeypatch):
    def fail(_data):
        raise vault.protect.ProtectError("no")

    monkeypatch.setattr(vault.protect, "protect", fail)

    with pytest.raises(vault.VaultError):
        vault.store(NEW)
    assert not vault.vault_path().exists()


@pytest.mark.skipif(sys.platform != "win32", reason="pythonw is Windows only")
def test_pythonw_can_read_the_stored_password(tmp_path):
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    vault.store(NEW)
    result = tmp_path / "result.txt"
    code = (
        "import sys, pathlib; from spy import vault; "
        "pathlib.Path(sys.argv[1]).write_text("
        "f'{pathlib.Path(sys.executable).name} {vault.load() == sys.argv[2]}')"
    )

    subprocess.run(
        [str(pythonw), "-c", code, str(result), NEW],
        cwd=Path(__file__).parent.parent,
        timeout=60,
        check=True,
    )

    assert result.read_text() == "pythonw.exe True"


# --- loading ---


def test_stored_password_wins_over_config():
    write_config(config_text(OLD))
    vault.store(NEW)

    cfg = load_config()

    assert cfg.email.app_password == NEW
    assert cfg.password_source == ENCRYPTED
    assert cfg.plaintext_left


def test_stored_password_alone_is_enough():
    write_config(config_text(None))
    vault.store(NEW)

    cfg = load_config()

    assert cfg.email.app_password == NEW
    assert not cfg.plaintext_left


def test_plain_text_still_works_until_migrated():
    write_config(config_text(OLD))

    cfg = load_config()

    assert cfg.email.app_password == OLD
    assert cfg.password_source == PLAIN_TEXT
    assert cfg.plaintext_left


def test_no_password_anywhere_is_an_error():
    write_config(config_text(None))

    with pytest.raises(ConfigError, match="set-password"):
        load_config()


def test_unreadable_store_does_not_fall_back_to_plain_text():
    write_config(config_text(OLD))
    vault.store(NEW).write_bytes(b"from another account")

    with pytest.raises(ConfigError, match="set-password") as raised:
        load_config()
    assert OLD not in str(raised.value)


def test_unparsable_config_does_not_quote_the_file():
    write_config("").write_bytes(f'{KEY} = "{OLD}"'.encode() + b"\xff")

    with pytest.raises(ConfigError) as raised:
        load_config()
    assert OLD not in str(raised.value)
    assert raised.value.__cause__ is None


# --- status ---


@pytest.mark.parametrize(
    "in_config, stored, expected",
    [
        (None, True, "encrypted"),
        (OLD, True, "encrypted, but a PLAIN TEXT copy"),
        (OLD, False, "PLAIN TEXT in config.toml"),
        (None, False, "NOT set"),
    ],
)
def test_password_status(in_config, stored, expected):
    write_config(config_text(in_config))
    if stored:
        vault.store(NEW)

    assert password_status().startswith(expected)


def test_status_command_reports_an_unreadable_store(capsys):
    vault.store(NEW).write_bytes(b"damaged")

    assert cli.main(["status"]) == 0
    assert "password: unreadable" in printed(capsys)


# --- set-password ---


def test_set_password_stores_what_was_typed(monkeypatch, capsys):
    typed(monkeypatch, f"  {NEW} ")

    assert cli.main(["set-password"]) == 0

    assert vault.load() == NEW
    assert "Stored encrypted" in printed(capsys)


def test_set_password_points_at_a_remaining_plain_text_line(monkeypatch, capsys):
    path = write_config(config_text(OLD))
    typed(monkeypatch, NEW)

    assert cli.main(["set-password"]) == 0

    assert "--from-config" in printed(capsys)
    assert path.read_bytes() == config_text(OLD).encode()


@pytest.mark.parametrize(
    "value", ["", "   ", "xxxx xxxx xxxx xxxx", "café", "ab\x16cd", "ab\ncd"]
)
def test_set_password_refuses_what_cannot_be_right(monkeypatch, capsys, value):
    typed(monkeypatch, value)

    assert cli.main(["set-password"]) == 1
    assert vault.load() is None


def test_set_password_never_reads_without_a_console(monkeypatch, capsys):
    typed(monkeypatch, NEW, console=False)
    monkeypatch.setattr(getpass, "getpass", lambda _p: pytest.fail("asked"))

    assert cli.main(["set-password"]) == 1
    assert vault.load() is None


def test_set_password_refuses_to_echo(monkeypatch, capsys):
    typed(monkeypatch, NEW)

    def cannot_hide(_prompt):
        import warnings

        warnings.warn("will echo", getpass.GetPassWarning, stacklevel=1)
        pytest.fail("read with echo")

    monkeypatch.setattr(getpass, "getpass", cannot_hide)

    assert cli.main(["set-password"]) == 1
    assert vault.load() is None


def test_set_password_takes_no_value_as_argument():
    with pytest.raises(SystemExit):
        cli.main(["set-password", NEW])


# --- migration ---


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_from_config_moves_the_password_and_keeps_the_rest(
    monkeypatch, capsys, newline
):
    before = config_text(OLD).replace("\n", newline).encode()
    path = write_config("")
    path.write_bytes(before)
    answers(monkeypatch, "yes")

    assert cli.main(["set-password", "--from-config"]) == 0

    after = path.read_bytes()
    kept = before.split(newline.encode())
    got = after.split(newline.encode())
    assert [i for i, (a, b) in enumerate(zip(kept, got, strict=True)) if a != b] == [3]
    assert got[3].startswith(b"# app_password is stored encrypted")
    assert vault.load() == OLD
    assert load_config().password_source == ENCRYPTED
    assert [
        p.name for p in path.parent.iterdir() if OLD.encode() in p.read_bytes()
    ] == []
    assert "revoke" in printed(capsys)


@pytest.mark.parametrize("answer", ["", "y", "no"])
def test_from_config_edits_only_after_yes(monkeypatch, capsys, answer):
    path = write_config(config_text(OLD))
    answers(monkeypatch, answer)

    assert cli.main(["set-password", "--from-config"]) == 0

    assert path.read_bytes() == config_text(OLD).encode()
    assert vault.load() == OLD  # both copies: spy still works
    assert "not changed" in printed(capsys)


@pytest.mark.parametrize("replace, expected", [("yes", OLD), ("no", NEW)])
def test_from_config_asks_before_replacing_a_stored_password(
    monkeypatch, capsys, replace, expected
):
    write_config(config_text(OLD))
    vault.store(NEW)
    remaining = answers(monkeypatch, replace, "yes")

    assert cli.main(["set-password", "--from-config"]) == 0

    assert remaining == []
    assert vault.load() == expected
    printed(capsys)


def test_from_config_with_nothing_to_move(monkeypatch, capsys):
    write_config(config_text(None))
    monkeypatch.setattr("builtins.input", lambda _p: pytest.fail("asked"))

    assert cli.main(["set-password", "--from-config"]) == 0
    assert "Nothing to do" in printed(capsys)


@pytest.mark.parametrize(
    "text",
    [
        f'email.{KEY} = "{OLD}"\nemail.sender = "a@example.com"\n',
        f'email = {{ sender = "a@example.com", {KEY} = "{OLD}" }}\n',
        f'[email]\nsender = "a@example.com"\n{KEY} = """\n{OLD}"""\n',
    ],
)
def test_a_line_that_cannot_be_removed_safely_is_left_alone(monkeypatch, capsys, text):
    path = write_config(text)
    answers(monkeypatch, "yes")

    assert cli.main(["set-password", "--from-config"]) == 1

    assert path.read_bytes() == text.encode()
    assert "by hand" in printed(capsys)


def test_only_the_email_table_is_edited():
    text = config_text(OLD) + f'\n[other]\n{KEY} = "keep"\n'
    path = write_config(text)

    assert remove_plaintext_password(path)
    assert path.read_text(encoding="utf-8").endswith(f'[other]\n{KEY} = "keep"\n')


# --- the watcher's log ---


def test_start_log_names_interpreter_and_source_but_no_value(monkeypatch, caplog):
    write_config(config_text(OLD))
    monkeypatch.setattr(cli, "setup_logging", lambda: None)
    monkeypatch.setattr(cli, "set_level", lambda level: None)
    monkeypatch.setattr(cli, "get_default_detector", lambda: None)
    monkeypatch.setattr(cli, "run_forever", lambda *a: None)
    monkeypatch.setattr(spy.tray, "run_tray", lambda s: None)
    quiet = type("Banner", (), {"__init__": lambda *a: None})
    quiet.start = quiet.stop = lambda self: None
    monkeypatch.setattr(cli, "Banner", quiet)

    with caplog.at_level(logging.INFO, logger="spy"):
        assert cli.cmd_run(argparse.Namespace()) == 0

    [start] = [r for r in caplog.records if r.getMessage() == "spy starting"]
    assert start.executable == sys.executable
    assert start.password_source == PLAIN_TEXT
    assert any("set-password --from-config" in r.getMessage() for r in caplog.records)
    assert not any(OLD in str(vars(r)) for r in caplog.records)
