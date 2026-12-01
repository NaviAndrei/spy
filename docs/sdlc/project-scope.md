# spy HIDS: Scope

Related: [Charter](project-charter.md) · [Requirements](requirements-srs.md) · [Design](system-design-sdd.md)

## 1. Starting point (v1, in the repository today)

Armed-state input detection, 10 s arming and sending delays, 60 s cooldown, screenshot plus time, hostname and IP location, Gmail delivery with certificate verification, on-disk retry queue (encrypted, with 7 and 30 day expiry), 30-day log expiry, a single-instance lock, locked state changes that keep the last known state when the file cannot be read (FR-12, 2026-12-01; not yet run on the device), `erase --all`, an on-screen monitoring notice, JSON logs, heartbeat, tray and CLI, with `status` reporting whether the logon shortcut exists, and a `set-password` command that keeps the app password encrypted (FR-14; a plain-text line in `config.toml` still works, with a warning, until v2.0) [V]. The 227 tests pass and the runtime packages are installed for the interpreter on the target laptop [V].

**Added 2026-11-30:** encryption, expiry, erase and the notice. The runs dated 2026-11-29 below predate them. Later the same day the screenshot was moved ahead of the IP lookup, and the lookup and mail onto a sender thread (FR-13); of the runs below, only the FR-13 one covers that.

**Encrypted app password (FR-14), 2026-11-30.** The owner moved the password out of `config.toml` on the target laptop. `status` then reported `password: encrypted`, and the log showed a watcher, started by hand with `python.exe` before any restart, reading it from the encrypted store [V]. **Reported by the owner, not checked against the log:** after a restart, sending succeeded. The report does not say whether Windows started the watcher at logon under `pythonw`, or whether the message was an alert or a test email.

**Live run with FR-13, 2026-11-30** [V, from the log]: the watcher and sender threads started, spy was armed and the banner shown. Input was detected, and the alert with its screenshot was stored 0.27 s after detection (one sample, not timed from the input itself). The mail server accepted it on the first attempt 12 s after storing, with a 2.5 s send, and disarming hid the banner. The log shows no lookup failure. The owner ran the test and reported that it passed. It did not cover a slow or dead network, a disarm during the delay, or Quit during a send. CI passed on the same code (commit `81373f8`): ruff reported nothing and 145 tests passed.

**Live run with these, 2026-11-30** [V]: one watcher under `pythonw`, armed from the CLI, the banner shown; real input was detected, the alert was stored encrypted, the mail server accepted it 11 s later on the first attempt, and disarming hid the banner. The owner confirmed the same day that the email arrived with its screenshot.

**Live run, 2026-11-29** [V]: armed from the CLI under `pythonw`, real input was detected, a screenshot of 3840×1080 was captured and stored 1.1 s after detection (one sample, IP lookup included), and the mail server accepted the alert on the first attempt.

**Offline run, 2026-11-29** [V]: with no network, input was detected, the IP lookup failed and the screenshot was still stored. Two send attempts failed 30 s apart, the alert stayed queued, and the third attempt, 60 s later with the network back, was accepted. A second alert raised during the outage was cancelled by disarming within its delay. The location is looked up only at capture, so an alert captured offline carries none [I].

**Confirmed by the owner, 2026-11-29:** the alert emails arrived in the mailbox, and the tray menu is present.

**Reported by the owner, 2026-11-29:** Arm, Disarm and Quit from the tray menu, and the startup shortcut check, were tested by hand and passed.

**The device record does not corroborate that report** [V, checked 21:15 on 2026-11-29]: the log holds no tray-click or "spy stopped" line, the watcher started at 19:32 was still running, and neither a Startup folder nor the user's Run key held a spy entry. Repeat the test and confirm the log lines before relying on it for a release gate.

**Not verified:** log rotation; from the device record, reading the encrypted app password in a watcher started at logon (see the owner's report above).

## 2. In scope

| Release | Content |
|---|---|
| v1.1 | Single instance, safe state handling, screenshot-first capture, encrypted credential, autostart check, CI and scans |
| v2.0 | Local SQLite store; session, device and (optional) process sensors; rule engine; evidence chain; encrypted evidence; tamper notices; email cap; retention, erase and export |
| v2.1 | On-demand review screen on the same laptop, bound to loopback |

## 3. Out of scope

| Item | Reason |
|---|---|
| Input or screen capture on the lock screen or secure desktop | Operating system boundary |
| Network intrusion detection, packet capture | Different product |
| Central server, cloud backend, fleet management, multiple users | Own devices only, $0 |
| Admin-level or kernel components (drivers, Sysmon, ETW sessions) | Constraint C-01 |
| Failed-logon detection from the Security log | Access denied to the normal user [V], see OD-5 |
| Blocking or responding (locking, killing processes) | Detection only |
| Webcam, audio, keystroke content | Privacy; only input *timing* is read |
| LLM-based triage | See [charter section 3](project-charter.md#3-differentiators) |
| Work or employer-managed devices, other people's devices | Legal exposure |
| macOS and Linux as supported targets | The portable detector stays a development aid |

## 4. System boundary

```mermaid
flowchart LR
  subgraph Laptop["Owner's Windows 11 laptop, normal user session"]
    OS["Windows APIs: input time, session and device notices, process list"]
    Agent["spy agent"]
    Data[("APPDATA spy folder: config, database, evidence, logs")]
    UI["Tray, CLI, local review page"]
  end
  Mail["Gmail SMTP"]
  Geo["ipinfo.io"]
  Inbox["Owner's mailbox"]
  OS --> Agent
  Agent <--> Data
  UI <--> Agent
  Agent -->|alert over TLS| Mail
  Mail --> Inbox
  Agent -->|IP lookup over HTTPS| Geo
```

Inside the boundary: the agent, its files, tray, CLI and review page. Outside: Windows itself, Gmail, ipinfo.io and the network.

## 5. Assumptions

| ID | Assumption | Label |
|---|---|---|
| A-01 | Windows 11, Python 3.11 or later (3.12.10 on the target laptop) | [V] |
| A-02 | The agent runs without elevation (the checks below ran at medium integrity) | [V] |
| A-03 | The Security event log is denied to the normal user | [V] |
| A-04 | `Microsoft-Windows-Kernel-PnP/Configuration` and `System` logs can be queried without elevation | [V] |
| A-05 | `DriverFrameworks-UserMode/Operational` is disabled on the target laptop, so it cannot be relied on | [V] |
| A-06 | Session lock and unlock notifications can be received without admin rights | [I] documented API with no stated requirement; spike S1 |
| A-07 | Device arrival notifications can be received without admin rights | [U] spike S2 |
| A-08 | The owner uses a password-protected account and locks the screen when away | [U] |
| A-09 | A network is usually available within 7 days of an incident | [U] |
| A-10 | One to three laptops, each running independently | [U] |

## 6. Dependencies

A Gmail account with 2-Step Verification and an app password; ipinfo.io (failure tolerated); a GitHub Free public repository (OD-7); the Python packages in `requirements.txt`.
