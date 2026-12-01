# spy: Operations Runbook

Related: [README](../../README.md) (setup and CLI reference) · [Test plan](../sdlc/test-plan.md) · [Release runbook](release.md) · [Risks](../sdlc/high-level-risks.md)

This runbook is for the owner running spy on their own Windows 11 laptop. It says what to check, how to act, and what to do when something is wrong. It does not repeat setup steps; those are in the [README](../../README.md).

Commands are run from the repository folder in PowerShell. `python -m spy <command>` is the form used everywhere below.

## 1. Routine checks

| When | Check | Command or place | Why |
|---|---|---|---|
| After each logon | The watcher runs and the state is as expected | `python -m spy status` | Alerts depend on a running watcher (R-05) |
| Monthly | A test mail arrives | `python -m spy test-email` | Catches a revoked app password or a Google restriction (R-09) |
| Monthly | Autostart is still installed | `python -m spy status` shows `autostart: installed` | Autostart can be turned off in Task Manager without spy knowing (R-05) |
| Monthly | Unsent alerts are not piling up | `pending alerts` in `status` | A growing count means sending fails |
| Monthly | Log has no send failures | See section 4 | Silent failures are the largest risk |
| Each release | Live armed test | [Test plan section 5](../sdlc/test-plan.md#5-manual-device-checklist) | Required by the release gate |

Expected output of `status` when all is well: `armed` as you left it, `watcher: running (pid ...)`, `last send: ok` after an alert, `pending alerts: 0`, `autostart: installed`, and `password: encrypted`.

## 2. Starting and stopping

**Start by hand:**

```powershell
python -m spy run
```

This window stays open and blocks. Stop it with the spy tray icon, Quit, or by closing the window.

**Start at logon.** Run the installer once:

```powershell
powershell -ExecutionPolicy Bypass -File install_startup.ps1
```

It creates `spy.lnk` in your Startup folder. The shortcut points at the Python found on `PATH` when the script ran. Run the installer again if you move the repository folder or change the Python installation, because `status` reports only that the shortcut exists, not where it points.

**Quit.** Use Quit in the tray menu.

**Two watchers.** Only one `run` is allowed per Windows user. A second `run` exits and leaves the first one alone, so starting spy by hand while autostart is already running is harmless.

## 3. Arming and disarming

- Every start is **disarmed** (FR-02). Arm when you leave the laptop, and disarm when you return.
- `python -m spy arm` prints `Armed` once the state is written. It does not check that a watcher is running. Run `python -m spy status` and confirm `watcher: running` before you leave. If it says `NOT running`, start the watcher first.
- Disarming during the hold delay cancels the alert. The log then shows `Alert cancelled by disarm`.
- After changing `config.toml` or the password, Quit the watcher and start it again. `set-password` prints this reminder when a watcher is running. The running watcher keeps the old values until then.

## 4. When an alert does not arrive

Work down this list. Stop at the first step that explains the problem.

1. Run `python -m spy status`.
   - `watcher: NOT running`: the agent was not running when the event happened. Start it and arm again.
   - `armed: UNKNOWN`: the state file is damaged. Go to section 5.
   - `last send: FAILED`: the mail server refused or could not be reached. Go to step 2.
   - `pending alerts: N` with N above zero: alerts are waiting to be sent. They will go out when the network returns and the retry succeeds.
2. Run `python -m spy test-email`. If it fails, read the message on screen.
   - A certificate or host name error: sending is refused on purpose (NFR-19). Check the system clock and the network. Do not turn the check off.
   - A login error: the app password was revoked or is wrong. Go to section 6.
3. Read the last send errors in the log:

   ```powershell
   Get-Content "$env:APPDATA\spy\logs\spy.log" -Tail 50
   ```

   Look for lines whose `level` is `ERROR` or whose message mentions the send. Passwords and public IP addresses are never written there.
4. If the watcher was killed rather than quit from the tray, nothing tells you in this release. Run `status` after each logon, as in section 1, to catch it.

## 5. Damaged state file

If `status` shows `armed: UNKNOWN`, or the log has a `tamper` line, the file `%APPDATA%\spy\state.json` could not be read. The running watcher keeps its last state and does not overwrite the file.

1. Note what the watcher holds: `python -m spy status` shows `watcher holds: armed` or `disarmed`.
2. Decide the armed state you want, and run `python -m spy arm` or `python -m spy disarm`.
3. Confirm `%APPDATA%\spy\state.json.bad` exists. It is the damaged copy. Keep it until you have read the log, then delete it by hand if it is not needed.
4. Quit the watcher from the tray and start it again, so the new state is read.

A file that was changed by hand while spy was stopped is not detected. That gap is FR-22, which is planned.

## 6. Email password

**Rotate it, or replace it after a suspected leak:**

1. Revoke the old App Password in the Google account, under App passwords.
2. Create a new App Password named `spy`.
3. Run `python -m spy set-password` and paste the new password at the prompt. Nothing is shown.
4. Quit the watcher from the tray and start it again.
5. Run `python -m spy test-email`.

If a plain-text password is still in `config.toml`, `status` shows `PLAIN TEXT in config.toml`. Run `python -m spy set-password --from-config` to move it. The command deletes the line only if it can do so safely, and it makes no backup. Old copies may remain on disk or in backups, so revoke that App Password as well.

If you used the App Password on a network you do not trust before the certificate check was fixed on 2026-11-29, revoke it (risk R-18).

## 7. Erasing evidence

`python -m spy erase --all` deletes every queued alert and screenshot that is waiting to be sent. The command lists what it will delete and asks you to type `yes`. Anything else cancels it.

- Alerts not yet emailed are never sent after erasing.
- Log files and alert emails already in your mailbox are not removed. Delete those by hand.

Use this when the evidence is no longer needed or after a test. It cannot be undone.

## 8. Logs and health files

| File | What it is | Kept |
|---|---|---|
| `%APPDATA%\spy\logs\spy.log` | One JSON object per line, with a `run_id`, and an `alert_id` for each alert | Rotated at 1 MB, 5 old files; lines older than 30 days removed |
| `%APPDATA%\spy\health.json` | Heartbeat written by the watcher; read by `status` | Overwritten |
| `%APPDATA%\spy\state.json` | Armed state | Until changed |
| `%APPDATA%\spy\pending\` | Encrypted unsent alerts | Screenshots expire after 7 days; `erase --all` clears them |
| `%APPDATA%\spy\smtp.dpapi` | App password, encrypted for your Windows account | Until replaced |

Reading the log is the first step for any problem. Do not paste its contents into a public place: a traceback can include your Windows user name in a file path.

## 9. Upgrading spy

1. Get the new code: `git pull` in the repository folder.
2. Install the dependencies: `python -m pip install -r requirements.txt`.
3. Quit the watcher from the tray.
4. Start it again: `python -m spy run`, or log off and on if autostart is installed.
5. Run `python -m spy status` and `python -m spy test-email`.

If the dependency install fails, the old watcher keeps running until you quit it. Do not quit it until the install succeeds.

## 10. Known limits

These are not fixed yet. Each has a reason to be aware of it on the day it matters.

| Limit | Effect | Where it is tracked |
|---|---|---|
| `arm` reports `Armed` even if no watcher runs | Use `status` to check the watcher | Section 3 |
| A killed watcher leaves no message in this release | Alerts stop until someone runs `status` | NFR-08, FR-22 (planned) |
| Autostart cannot be confirmed as enabled, only as present | Task Manager can disable it | R-05 |
| Theft of a laptop that never reconnects loses unsent evidence | Accepted | R-16 |
| An administrator can defeat the agent | Accepted | [Risks section 3](../sdlc/high-level-risks.md#3-residual-risks-to-accept-need-sponsor-sign-off) |
| The App Password is not yet encrypted if a plain-text line is left in `config.toml` | Run `set-password --from-config` | FR-14 |

## 11. Who acts

The owner acts on every item in this runbook. There is no on-call rota, no separate reviewer, and no separate operator (risk R-06).
