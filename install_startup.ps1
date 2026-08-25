<#
.SYNOPSIS
    Installs spy to run automatically at Windows logon (no admin required).

.DESCRIPTION
    Creates a shortcut in your per-user Startup folder that launches
    `pythonw -m spy run` (pythonw = no console window) with this repo's
    folder as the working directory. Windows starts everything in the
    Startup folder automatically each time you log in.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install_startup.ps1
#>

$ErrorActionPreference = "Stop"

$repoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$startupDir = [Environment]::GetFolderPath("Startup")
$shortcutPath = Join-Path $startupDir "spy.lnk"

# Find pythonw.exe next to whichever python is on PATH.
$python = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $python) {
    throw "python not found on PATH. Install Python 3.11+ and re-run this script."
}
$pythonw = Join-Path (Split-Path $python) "pythonw.exe"
if (-not (Test-Path $pythonw)) {
    Write-Warning "pythonw.exe not found next to python.exe; falling back to python.exe (a console window will stay open)."
    $pythonw = $python
}

$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $pythonw
$shortcut.Arguments = "-m spy run"
$shortcut.WorkingDirectory = $repoDir
$shortcut.WindowStyle = 7  # minimized
$shortcut.Description = "spy laptop intrusion detector"
$shortcut.Save()

Write-Host "Installed startup shortcut: $shortcutPath"
Write-Host "spy will start automatically (disarmed) the next time you log in."
Write-Host "To test right now without rebooting, run: & `"$pythonw`" -m spy run"
