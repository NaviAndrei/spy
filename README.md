# spy — laptop intrusion detector

Runs quietly in the background on your Windows laptop. When you **arm** it
before stepping away, any keyboard or mouse activity triggers an email to you
with a timestamp, hostname, approximate location (via public IP), and a
screenshot of what's on screen.

## How it works

- **`python -m spy run`** starts the background watcher and a system tray icon
  (a red dot). It starts **disarmed** — using your laptop normally does
  nothing. Only one watcher runs at a time: a second `run` says so and exits.
  After updating spy, quit the one already running before starting it again.
- Click **Arm** in the tray (or run `python -m spy arm`) before you walk away.
- Input in the first **10 seconds** after arming is ignored, so you can step
  away.
- Later input is captured at once. The screenshot is stored first; the IP
  location is looked up afterwards (given up after 6 seconds), and mail is sent
  separately, so a slow network does not delay the next screenshot.
- The alert is emailed **10 seconds** after capture, unless you disarm first. Disarming needs no password, so an intruder who notices
  the tray icon in time can cancel it too. Set `alert_delay_seconds = 0` to
  send immediately.
- If sending fails (for example offline), the alert and its screenshot stay
  in `%APPDATA%\spy\pending\` and are retried after 30 seconds, doubling up
  to 10 minutes, even after a disarm or restart. At most 20 are kept. An
  alert still waiting when you quit is sent at the next start.
- At the first activity after the arming delay, a red **banner** appears at the
  top of the main screen and says the computer is monitored and what is
  recorded. It stays until you disarm.
- Each input sends **one alert email**, then
  a **60-second cooldown** (configurable) before another alert can fire, so
  your inbox isn't flooded while the intruder keeps typing.
- When you're back, click **Disarm** (or run `python -m spy disarm`).

### What it can't see (by OS design, not a bug)

Windows runs the **lock screen** on a separate "secure desktop" that no
ordinary user-session app — including this one — is allowed to observe. So
`spy` can't screenshot or read input typed *at* the lock screen. It reliably
catches activity the moment the interactive desktop is live (i.e. someone is
in your unlocked session), which is the scenario "arm before you step away,
alert if touched" is built for.

## Privacy

- **Notice:** the banner appears only after activity is detected, so the first
  screenshot is normally taken before anyone can see it. It covers the primary
  monitor only, cannot appear on the lock screen, and can show up in later
  screenshots. Anyone who sees it can still disarm, because disarming needs no
  password. The tray tooltip says spy is armed the whole time.
- **Encryption:** queued screenshots and alert details are encrypted for your
  Windows account (DPAPI). Another account or another PC cannot read them. Other
  programs running as you can.
- **Expiry:** an unsent screenshot is deleted after 7 days and its alert after
  30, the same for unreadable `.bad` entries. This happens only while spy runs.
- **Erase:** `python -m spy erase --all` deletes everything queued, after you
  type `yes`. It overwrites before deleting, which cannot guarantee removal from
  an SSD or a backup. It does not delete data from the
  [v2 preview](#preview-the-v2-engine), which also does not expire.
- **What erase leaves:** log files in `%APPDATA%\spy\logs\` (lines are dropped
  after 30 days, while spy runs) and the alert emails. To erase those now,
  delete the log folder with spy stopped, then search your mailbox for `spy:
  activity detected`, delete the messages and empty the bin. Delete alert
  emails after 30 days unless they are evidence in an open matter.
- Use spy only on your own devices, only to protect them, and do not share what
  it captures.

## Setup

1. **Install Python 3.11+** on the Windows laptop (from python.org; check
   "Add python.exe to PATH" during install).
2. **Clone/copy this repo** onto the laptop, then in the folder:
   ```
   pip install -r requirements.txt
   ```
3. **Create a Gmail App Password**:
   - Enable 2-Step Verification on the Gmail account (required for App
     Passwords): https://myaccount.google.com/security
   - Generate one at https://myaccount.google.com/apppasswords
     (choose "Other" / name it "spy").
4. **Configure spy**:
   ```
   copy config.example.toml %APPDATA%\spy\config.toml
   ```
   Edit `%APPDATA%\spy\config.toml`:
   - `email.sender` — the Gmail address the App Password belongs to.
   - `email.recipient` — where alerts go; defaults to `sender` if left blank.
5. **Store the App Password encrypted**:
   ```
   python -m spy set-password
   ```
   Paste or type it at the prompt; nothing is shown. It is kept in
   `%APPDATA%\spy\smtp.dpapi`, readable only by your Windows account.
6. **Verify email works**:
   ```
   python -m spy test-email
   ```
   You should get a "spy: test email" in your inbox within seconds.

## Running it continuously

Run manually:
```
python -m spy run
```

Or install it to start automatically at every login (no admin rights
needed):
```
powershell -ExecutionPolicy Bypass -File install_startup.ps1
```
This drops a shortcut in your Startup folder that launches
`pythonw -m spy run` (no console window) whenever you log in. It always
starts **disarmed** — you still arm it manually each time you step away.

`python -m spy status` shows `autostart: installed` when that shortcut exists.
It does not check where the shortcut points, so run the script again if you
move the folder or change Python, and it cannot tell whether you switched the
entry off in Task Manager.

## Preview: the v2 engine

`python -m spy run --engine v2` runs the engine that is being built for v2.0.
It is off by default, and without the flag spy behaves as described above.

- It mails each incident once the send delay is over. A failed send is retried
  after 30 s, doubling to 600 s, also after a restart. Alerts that v1 had
  already queued are still sent. Incidents queued by an earlier preview run are
  mailed at the next start.
- Each mail carries the incident number and hash, so your mailbox holds a copy
  of them outside the laptop. `python -m spy verify` checks the database;
  `python -m spy verify --expect <number> <hash>`, with the values from your
  latest mail, also shows whether newer records were removed. It detects
  changes, it does not prevent them.
- There is **no daily email cap** yet. A mail can arrive twice if spy stops
  just after the server accepted it.
- Arm, disarm, the arming delay, the cooldown and the send delay work as in v1.
  Each alert becomes an incident in `%APPDATA%\spy\spy.db`, with its screenshot
  in `%APPDATA%\spy\evidence\`. Details and screenshots are encrypted for your
  Windows account. Disarming within the send delay cancels the incident and
  deletes the screenshot; the record without it stays. `status` shows how many
  wait to be sent and the latest send error.
- **Preview data does not expire**, and `erase --all` does not delete it. To
  delete it, quit spy and then run:

```powershell
Remove-Item "$env:APPDATA\spy\spy.db*", "$env:APPDATA\spy\evidence" -Recurse
```

## CLI reference

| Command              | Effect                                            |
|-----------------------|---------------------------------------------------|
| `python -m spy run`             | Start the watcher + tray icon (blocks)             |
| `python -m spy run --engine v2` | Preview of the v2.0 engine                         |
| `python -m spy arm`             | Arm — next activity triggers an alert              |
| `python -m spy disarm`          | Disarm — stop alerting                             |
| `python -m spy status`          | Show watcher health, armed state, autostart        |
| `python -m spy erase --all`     | Delete all queued alerts and screenshots           |
| `python -m spy verify`          | Check the v2 evidence chain (read-only)            |
| `python -m spy test-email`      | Send a one-off test email to verify SMTP config    |
| `python -m spy set-password`    | Store the Gmail App Password encrypted             |

## Configuration reference (`config.toml`)

```toml
[email]
sender = "you@gmail.com"
recipient = ""                          # blank = same as sender

[detector]
poll_interval_seconds = 0.2   # how often to check for new input

[alert]
cooldown_seconds = 60         # min seconds between two alert emails
arm_delay_seconds = 10        # ignore input right after arming
alert_delay_seconds = 10      # time to disarm before the email goes out

[logging]
level = "INFO"                # DEBUG, INFO, WARNING or ERROR
```

`config.toml` is git-ignored. Only `config.example.toml` (with placeholders) is
tracked.

## The App Password

`set-password` encrypts it for your Windows account (DPAPI). Another account or
PC cannot read it, so run the command again after reinstalling Windows. Other
programs running as you can. `erase --all` does not delete it; delete
`%APPDATA%\spy\smtp.dpapi` to do that. Restart a running watcher after changing
it. `status` says how it is kept, never what it is.

**Moving from a plain-text `config.toml`:** earlier versions kept the password
in an `app_password` line. That still works in v1.1, with a warning, and **stops
working in v2.0**. To move it:

```
python -m spy set-password --from-config
```

This encrypts the value without showing it, then removes the line after you type
`yes`. It keeps no backup. Removing the line cannot erase old copies on an SSD or
in a backup, so then revoke that App Password, create a new one and run
`python -m spy set-password`.

If `status` says `unreadable`, or the log says the stored password cannot be
used, run `set-password` again. spy does not fall back to `config.toml` then.

## Logs and health

`python -m spy run` writes `%APPDATA%\spy\logs\spy.log`, one JSON object per
line, rotated at 1 MB with 5 old files kept. Lines older than 30 days are
removed. Each line carries a `run_id`, and each alert an `alert_id`. Crashes
are logged there too, which matters under `pythonw` where there is no console.
Passwords are never logged, email addresses are masked, and the public IP and
screenshots are left out. Error tracebacks can contain local file paths,
including your Windows user name.

```powershell
Get-Content "$env:APPDATA\spy\logs\spy.log" -Tail 20
```

`python -m spy status` shows whether the watcher is running (it writes a
heartbeat to `health.json`) and whether the last alert email was sent. The
other commands don't write to the log, except to add one line when they turn
down a second `run` or replace a damaged state file.

## If the state file is damaged

spy keeps the armed state in `%APPDATA%\spy\state.json`. If that file cannot be
read, or disappears, a running watcher **stays as it was** and logs one error
marked `tamper`. It does not write over the file. `status` shows `armed: UNKNOWN`
with the reason and what the watcher holds, and the tray tooltip says so.

To repair it, run `python -m spy arm` or `python -m spy disarm`. The old file is
copied to `state.json.bad` first. `run` does the same at start and begins
disarmed.

This does not catch someone who writes a valid file by hand, or deletes it while
spy is stopped. After updating spy, Quit it in the tray and start it again.

## Development / running the tests

The core logic (arming, cooldown, config parsing, email composition) has no
OS-specific dependencies and is unit tested with mocks — it runs on any
platform:

```
pip install -r requirements.txt
pip install pytest
python -m pytest
```

The real Windows input detector (`spy/detector_windows.py`, using
`GetLastInputInfo`) and the tray icon are only exercised on an actual Windows
machine.

Learning to program? [How the single-instance lock works](docs/learn/single-instance-lock.md)
explains one small part of the code step by step.

## Out of scope

- Capturing input/screenshots on the Windows lock screen (OS security
  boundary — see above).
- Webcam capture (screenshot was chosen instead).
- Auto-arm-on-idle or passphrase-based disarm (arming/disarming is fully
  manual, via CLI or tray).
