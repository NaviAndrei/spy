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

### 2.1 Results, 2026-11-29

Scripts are in [`spikes/`](../../spikes). Python 3.12.10, Windows 11, `.venv` built on the system packages (mss 10.2.0). Values are measured [V] unless marked.

| ID | Measured | Verdict |
|---|---|---|
| S1 | `elevated=False`, session registration returned True; 20 s run saw 0 locks and 0 unlocks because nobody locked | **Not completed**: the 10 lock and unlock cycles need the owner |
| S2 | `elevated=False`, device registration returned True; 20 s run saw 0 insertions because nothing was plugged in | **Not completed**: the 10 insertions need the owner |
| S3 | `pythonw.exe`: `protect` then `check` in a second process, "round trip OK, rebooted since protect: False", both exit 0 | **Not completed**: reboot and logon not done |
| S4 | 50 of 50 captures, two 1920x1080 monitors: min 182, median 188, p95 198, max 222 ms; CPU 157 ms per capture; PNG 547 KB | **Pass** (under 800 ms). One screen content, unchanged during the run; busier screens may be slower [I] |

To finish S1 to S3, from the repository root:

```powershell
.venv\Scripts\python.exe spikes\s1_s2_notices.py --seconds 600
```

Lock and unlock 10 times and insert a USB device 10 times, some while locked. Then restart Windows, log in and run:

```powershell
.venv\Scripts\pythonw.exe spikes\s3_dpapi.py check
```

Results are appended to `spike-s1-s2.log` and `spike-s3.log` in `%APPDATA%\spy`.

## 3. Alternatives considered

| Option | Why not |
|---|---|
| Use an existing HIDS (an agent that reports to a server) | Typically needs admin and a server [U]; does not give the arm-and-photograph behaviour |
| Windows built-in auditing plus Sysmon | Needs admin [I]; no off-device alert on its own [I] |
| Stop at v1 | Valid fallback. v1.1 alone is worthwhile |
