"""FR-15: `status` says whether spy is set to start at logon."""

from pathlib import Path

import pytest

import spy.__main__ as cli
from spy import autostart

INSTALLER = Path(__file__).resolve().parents[1] / "install_startup.ps1"


@pytest.fixture
def windows(monkeypatch):
    """The Startup folder is a Windows idea; conftest already redirects APPDATA."""
    monkeypatch.setattr(autostart.sys, "platform", "win32")


def autostart_line(capsys):
    assert cli.main(["status"]) == 0
    [line] = [
        x for x in capsys.readouterr().out.splitlines() if x.startswith("autostart:")
    ]
    return line


def test_status_says_autostart_is_not_installed(windows, capsys):
    assert autostart_line(capsys) == (
        "autostart: NOT installed (see install_startup.ps1)"
    )


def test_status_says_autostart_is_installed(windows, capsys):
    path = autostart.shortcut_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(b"")
    assert autostart_line(capsys) == "autostart: installed"


def test_a_folder_with_the_shortcut_name_does_not_count(windows, capsys):
    autostart.shortcut_path().mkdir(parents=True)
    assert "NOT installed" in autostart_line(capsys)


def test_status_says_unknown_off_windows(monkeypatch, capsys):
    monkeypatch.setattr(autostart.sys, "platform", "linux")
    assert autostart_line(capsys) == "autostart: unknown (no Windows Startup folder)"


def test_installer_writes_the_shortcut_that_status_looks_for():
    script = INSTALLER.read_text(encoding="utf-8")
    assert 'GetFolderPath("Startup")' in script
    assert f'"{autostart.SHORTCUT_NAME}"' in script
