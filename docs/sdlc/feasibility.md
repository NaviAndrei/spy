# spy HIDS: Feasibility

Related: [Charter](project-charter.md) · [Scope](project-scope.md) · [Risks](high-level-risks.md) · [Budget](budget.md)

## 1. Decision

**Go for v1.1. Conditional go for v2.0 and v2.1**, subject to the conditions below.

| Dimension | Verdict | Basis | Condition |
|---|---|---|---|
| Technical | Conditional go | v1 exists and its tests pass [V]. Some device logs are readable without admin [V]. Session and device notifications are unproven here | Spikes S1 to S4 succeed or their fallbacks are adopted |
| Economic | Go | No required cash cost; CI fits the free allowance [I] | The effort estimate stays acceptable to the owner |
| Legal | Conditional go | Captures can contain other people's personal data. The GDPR household exemption is read narrowly. The best-known case, CJEU C-212/13, concerned a camera filming public space, so it does not decide this one [I] | Design as if GDPR applies: own devices only, visible notice, short retention, erase on request |
| Operational | Conditional go | Single maintainer; live armed and offline-retry runs passed on 2026-11-29; autostart currently absent [V] | The M1 release gate passes before v2.0 starts |

This is an engineering assessment, not legal advice. NIS2 is expected not to apply to a private person's own tool [I].

## 2. Spikes (time-boxed)

S3 and S4 open v1.1, which depends on them. S1 and S2 must finish before v2.0.

| ID | Question | Pass condition | Box | If it fails |
|---|---|---|---|---|
| S1 | Can a hidden window receive lock and unlock notices without elevation? | `WTS_SESSION_LOCK` (0x7) and `WTS_SESSION_UNLOCK` (0x8) seen 10 out of 10 times | 4 h | Poll the session state |
| S2 | Can the same window receive device arrival without elevation? | USB insert seen 10 out of 10 times, locked and unlocked | 4 h | Read the Kernel-PnP log (assumption A-04) |
| S3 | Does DPAPI work under `pythonw` at logon? | Round trip succeeds after a reboot | 2 h | Windows Credential Manager |
| S4 | How long does a full multi-monitor screenshot take? | 95th percentile under 800 ms over 50 runs | 2 h | Revise NFR-01 |

### 2.1 Results, 2026-11-29, 2026-11-30 and 2026-12-15

Scripts are in [`spikes/`](../../spikes). Python 3.12.10, Windows 11, `.venv` built on the system packages (mss 10.2.0). Values are measured [V] unless marked.

| ID | Measured | Verdict |
|---|---|---|
| S1 | Run on 2026-12-15, `elevated=False`: 10 `lock` and 10 `unlock` notices for 10 lock and unlock cycles, none missed | **Pass** (10 of 10) |
| S2 | Run on 2026-12-15, `elevated=False`: 11 insertions while locked and 10 while unlocked, all seen as device arrival, 6 to 10 s apart, registered for all device interface classes. A stick arrives as notices of 5 interface classes [V]. Ten of the unlock cycles also produced a burst of 4 notices of other interface classes in the same second as the unlock, without a USB insertion; these are not stick insertions [V], and probably an internal device such as a camera [U] | **Pass** (10 of 10 unlocked, 11 of 11 locked). Notices for all classes include noise at unlock, so #9 must filter |
| Logon and logoff | Start from the Startup folder, then sign out and in twice (2026-12-15). Logoff: `WM_QUERYENDSESSION` then `WM_ENDSESSION confirmed=True logoff` reached the window both times [V]. The session notice `logoff` (0x6) did not appear in the log [V]. Logon: no notice, because the script starts after the logon: 6 min 32 s after the shell started the first time and 3 min 40 s the second time, with a new session id each time [V]. That the Startup folder started it is assumed [I]; the log does not say who launched it | Observed, see 2.2. Logon is not a notice a Startup process can receive |
| S3 | `pythonw.exe`: a dummy value protected on 2026-11-29. Windows restarted on 2026-11-30 at 13:38; after logon `check`, run by hand at 14:01, reported "round trip OK, rebooted since protect: True" | **Pass**. Not run from a startup entry |
| S4 | 50 of 50 captures, two 1920x1080 monitors: min 182, median 188, p95 198, max 222 ms; CPU 157 ms per capture; PNG 547 KB | **Pass** (under 800 ms). One screen content, unchanged during the run; busier screens may be slower [I] |

### 2.2 Decision for issues 8 and 9, and proposed change to FR-17

Run the script again with `.venv\Scripts\python.exe spikes\s1_s2_notices.py --seconds 600`. It writes to `spike-s1-s2.log` in `%APPDATA%\spy`, records only the first 32 bits of each device interface class and never a serial number.

**Mechanism for #8 (FR-17).** A hidden window with `WTSRegisterSessionNotification` for lock and unlock, without elevation. Logoff: handle `WM_QUERYENDSESSION` and `WM_ENDSESSION` (the 0x6 notice was not seen), and write the record before replying, because the process ends within seconds. Polling the session state is not needed.

**Mechanism for #9 (FR-18).** `WM_DEVICECHANGE` with `DBT_DEVICEARRIVAL` in the same hidden window, without elevation. Registering for all interface classes gave notices that are not USB insertions at every unlock, so register for the USB device interface class only (the notice `a5dcbf10` in the log is the first 32 bits of the USB device class [I]), or ignore arrivals within 3 s of an unlock. The Kernel-PnP log fallback (A-04) is not needed.

**Proposed change to FR-17 (not applied to the SRS).** Today FR-17 says "Detect session lock, unlock, logon and logoff". Observed: lock, unlock and logoff can be detected; logon cannot be received as a notice, because spy starts minutes after the logon and an agent started later sees only the session that already exists. Proposed text: "Detect session lock, unlock and logoff. Record the start of the agent in a new session (session id and time) as the logon." The wait before a Startup folder program runs (3 and 6 minutes in this test) leaves a time right after logon where nothing is watched. A scheduled task that runs at logon with no delay may remove it; this was not tested [U] and should be a part of #8 or its own issue.

## 3. Alternatives considered

| Option | Why not |
|---|---|
| Use an existing HIDS (an agent that reports to a server) | Typically needs admin and a server [U]; does not give the arm-and-photograph behaviour |
| Windows built-in auditing plus Sysmon | Needs admin [I]; no off-device alert on its own [I] |
| Stop at v1 | Valid fallback. v1.1 alone is worthwhile |
