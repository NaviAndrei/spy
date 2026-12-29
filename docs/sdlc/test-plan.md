# spy HIDS: Test Plan

Related: [Requirements](requirements-srs.md) · [Design](system-design-sdd.md) · [Risks](high-level-risks.md) · [Charter](project-charter.md) · [Operations](../runbooks/operations.md) · [Release](../runbooks/release.md)

Evidence labels are defined in the [charter](project-charter.md). Every requirement's test names are in [SRS section 6](requirements-srs.md#6-traceability). This plan says how tests are run and what is still not covered. It does not repeat the mapping.

## 1. Scope

This plan covers the spy agent as it is in the repository today (v1 and v1.1 work, FR-01 to FR-15) and the test approach for v2.0 and v2.1. It covers:

- Automated tests in `tests/`, run by pytest.
- The lint check, run by ruff.
- The secret check, `tests/test_no_secrets.py`.
- Manual checks on a real Windows 11 laptop, which automated tests cannot reach: the tray icon, the real screenshot, real input, real mail delivery and autostart at logon.

It does not cover the optional localhost review API (v2.1), which has no code yet. Its test approach is in section 7.

## 2. Test levels

| Level | What it proves | Where it runs | Tool | Current state |
|---|---|---|---|---|
| Unit | One module's rule, with Windows calls and mail replaced by fakes | CI and laptop | pytest | 227 tests collected and passing on 2026-12-01 [V] |
| Integration in one process | Several modules together: the service loop with a real outbox and state file in a temporary folder | CI and laptop | pytest, `tmp_path` | Part of the unit suite |
| Multi-process | Two `spy run` processes, the lock and the disarm from another process | CI (Windows) | pytest with subprocesses | Covered by `test_instance.py`, `test_main.py` and `test_state.py` |
| Static | Lint and unused code | CI | ruff 0.16.8, pinned in `.github/workflows/ci.yml` | Passing [V] |
| Secret | No credential in the repository | CI | `tests/test_no_secrets.py` | Passing [V] |
| Manual, device | Behaviour that needs the real desktop, network and mailbox | The laptop, recorded by hand | Checklist in section 5 | Partly done (see section 6) |
| Timing | Latency and resource budgets (NFR-01 to NFR-06) | The laptop | Timed script and performance counters | NFR-01 capture run 2026-12-01 (50 trials). NFR-05 and NFR-06 not run for v1.1 |
| Security | API negative tests, scans, ZAP (v2.1) | CI and laptop | Later release | Planned |

## 3. Environments

| Environment | Operating system | Python | Used for |
|---|---|---|---|
| CI | `windows-latest` on GitHub Actions | 3.12 | Every push to `main` |
| Laptop | Windows 11 Pro, owner's account | 3.12 in the repository's `.venv` | Manual checks and release smoke test |
| Linux | Ubuntu, `linux` job in CI | 3.12 | Added 2026-12-01; blocking since its first green run (GitHub run 46647517071). Windows-only tests are skipped and listed by `-rs` |

Two tests need Windows and are named in `ci.yml`: `test_real_detector_reports_a_past_timestamp` and `test_screenshot_uses_no_deprecated_call`. The lint check does not depend on the platform. An autouse fixture in `tests/conftest.py` points `APPDATA` at a temporary folder and replaces DPAPI with a stand-in, so tests do not touch the real data folder or the real user's encryption key.

## 4. Automated test rules

- **A defect gets a failing test before the fix** (charter section 7.4). The test name should say what must hold.
- **No test calls the real mail server, the real IP lookup or the real screen.** SMTP is replaced with a mock (for example `test_send_alert_uses_gmail_smtp_with_starttls_and_login`). A test that needs the real network is a manual check.
- **Time is injected.** Retention, cooldown and backoff tests move a fake clock. They must not sleep for real minutes.
- **Tests write only to temporary folders.** A test that touches `%APPDATA%\spy` is a defect.
- **Secrets never appear in test output or fixtures.** Use obviously fake values, and never a real address or password.
- **Skips are named.** CI runs with `-rs`, so every skipped test shows its reason.
- **Failures are reported with the output.** A red run is not released, and a flaky test is treated as a defect, not retried until green.

## 5. Manual device checklist

Run this on the laptop before each release tag (release gate, [charter section 6](project-charter.md#6-exit-gates)). Use a test mailbox or the owner's own mailbox with the alert recipient set to the owner. Record each line with the date and the result in the release notes, not in the repository's logs.

| # | Step | Expected | Checks |
|---|---|---|---|
| M1 | `python -m spy status` before anything | Disarmed, watcher not running or running, password encrypted, autostart as installed | FR-02, FR-09, FR-14, FR-15 |
| M2 | `python -m spy test-email` | A test mail arrives within a minute | FR-07, NFR-19 |
| M3 | Start `python -m spy run` in a window. Arm. Wait out the arm delay. Move the mouse | One alert after the hold delay, with a screenshot, time, host, IP and location | FR-03, FR-04, FR-05, FR-06 |
| M4 | Arm, move the mouse, then disarm within the hold delay | No alert mail. The log has "Alert cancelled by disarm". No cancellation email is sent yet; that notice belongs to FR-22, which is planned | FR-06 |
| M5 | Disconnect the network. Arm and trigger an alert. Wait 60 s. Reconnect | The alert is delivered after reconnection; `status` shows the pending count fall to zero | FR-08, NFR-09 |
| M6 | Start a second `python -m spy run` | It exits with a message and the first watcher keeps running | FR-11 |
| M7 | Damage `state.json` (copy it aside first). Check `status` and the log | `status` shows UNKNOWN with the reason; the file is not overwritten; the log has a tamper line | FR-12 |
| M8 | Repair with `python -m spy disarm`. Confirm `state.json.bad` exists | Armed state is disarmed; the damaged copy is kept | FR-12 |
| M9 | Quit from the tray, then log off and back on with autostart installed | Watcher is running again and disarmed | FR-02, FR-15, FR-14 (logon read, see section 6) |
| M10 | Tray icon and tooltip while armed, disarmed and UNKNOWN | Icon and tooltip match `status` | FR-01, FR-12 |
| M11 | Check `%APPDATA%\spy\logs\spy.log` after the run | JSON lines, no password, no public IP, email addresses masked | FR-10, NFR-11 |

Record each step as passed, failed or not run. A step that was not run stays marked as not run.

**Result 2026-12-01 (v1.1.0 candidate, owner's laptop): M1 to M11 all passed.** Log evidence: M5 offline alert `607a3ce1` delivered on attempt 7; M6 second instance exited; M7 tamper event logged; M8 `state.json.bad` kept on repair; M9 logon autostart ran `pythonw.exe` with the encrypted password; M10 tray states matched `status`; M11 log lines have no password, no public IP and masked addresses.

## 6. Current gaps (2026-12-01)

These are not failures. They are the list of what is not yet proven, so no one reads a green CI run as more than it is.

| Gap | Affects | Status |
|---|---|---|
| FR-12 on the real device: manual steps M7 and M8 | FR-12 | Verified on the device 2026-12-01 (M7, M8 passed) |
| FR-14 logon read: M9 with the stored password | FR-14, NFR-19 | Not verified. Owner reported a send after restart on 2026-11-30; not checked against the log. **Sponsor waiver for v1.1.0 (2026-12-01): the plain-text `config.toml` fallback stays, with its warning, until v2.0** |
| Autostart not installed on the laptop | FR-15, M9 | Closed 2026-12-01: autostart installed and M9 passed |
| Real data folder not tested with new code | FR-12, FR-13 | Open. Only temporary folders were used |
| Tray on screen after FR-12 | M10 | Closed 2026-12-01: M10 passed |
| Log rotation | FR-10 | Not verified on the device. **Sponsor waiver for v1.1.0 (2026-12-01): deferred past v1.1.0** |
| Screenshot and alert timing | NFR-01, FR-13 | Capture measured 2026-12-01: n=50, min 0.164 s, median 0.172 s, p95 0.183 s, max 0.266 s (`take_screenshot()` only, not timed from a real keypress) |
| Linux run | NFR-18 | Green on GitHub (run 46647517071, 2026-12-01). Not run on a Linux machine of the owner's; the `evdev` build tools are installed by an explicit `apt-get` step, not checked on a laptop |
| Coverage | NFR-16 | Measured in CI on the Windows and Linux jobs since 2026-12-02 (`pytest-cov`, table in the job output). `tools/check_core_coverage.py` fails the job when `spy/store.py`, `spy/chain.py` or `spy/rules.py` is under 80% line coverage; each is checked once its file exists. Local run on 2026-12-05: `spy/store.py` 97.1%, `spy/chain.py` 100%. **Sponsor waiver for v1.1.0 (2026-12-01): deferred past v1.1.0** |
| v2 records in `spy/store.py` (issue 2) | FR-16, FR-29, NFR-09 | Tests in `test_store.py` and `test_store_records.py` passed on the laptop on 2026-12-05 (102, none skipped). CI run 47544916720 for commit `648fa4e` is green: the log shows 381 passed on the Windows `check` job, with no skips reported, so the real DPAPI test `test_real_dpapi_is_the_default_and_round_trips` ran there; the `linux` job shows 372 passed and 9 skipped, that test among them ("DPAPI needs Windows"). Not used by `spy run`. Not tested: a process killed between saving a screenshot file and its row (no cleanup of such a file at start), and SQLite errors on reads, which are not wrapped in `StoreError`. The 7-day offline part of NFR-09 is not tested |
| Event queue and input sensor (issue 7) | FR-16, FR-04, NFR-04, NFR-15 | Tests in `test_events.py` and `test_input_sensor.py` passed on the laptop on 2026-12-15 (16). CI for commit `23ddbf5` (run 49565370666): Windows, Linux and security jobs green; the security job passed on a rerun after the gitleaks step failed on a GitHub API rate limit of the runner. Coverage of `spy/events.py` and `spy/sensors/input.py` is 100%. Not used by `spy run`, so no real input has gone through them. NFR-04 is shown with a synthetic sensor only. The queue limits the number of events, not the size of their text. A sensor that fails after it started is logged but not shown in the sensor status, and is not restarted (issue 11) |
| Rules file (issue 10) | FR-20, NFR-16, T-15 | 55 tests in `test_rules.py` passed on the laptop on 2026-12-15; `spy/rules.py` is at 100% line coverage. CI for commit `9af6dce` (run 49579915540): Windows, Linux and security jobs green. The file is only read and checked: nothing matches events to rules, applies suppression or the allowlist, or records the hash yet (issues 19, 11). Line numbers appear only for TOML syntax errors; a wrong value names the rule by its number and id. An empty file is rejected, so emptying it cannot turn detection off |
| v2 preview engine (issue 17) | FR-03, FR-04, FR-06, FR-13, FR-16, FR-21 | Tests in `test_engine.py`, `test_store_records.py` and `test_main.py` passed on the laptop on 2026-12-16 (483 in the whole suite); `spy/store.py` is at 96.7% and `spy/chain.py` at 100% line coverage. They use a fake screen, detector and location lookup. Run on the device 2026-12-29 (`spy run --engine v2`): armed from the tray, activity after the arming delay gave one incident, stored 0.47 s after detection, sealed and then queued after the send delay; a read-only check of `spy.db` showed a matching chain head, one delivery and a screenshot file that is not a plain PNG. CI for `4d2ab83` (run 52515855191) is green on all three jobs. Not done: disarm within the send delay on the device, NFR-01 over 50 trials timed from a real input, and opening the stored screenshot. A disarm made while spy is stopped does not cancel incidents left over, and a screenshot that cannot be deleted is tried again only at the next cancel or start |
| Verify and mail witness (issue 5) | FR-21, NFR-11 | `test_verify.py` and `test_delivery.py`, on temporary databases with a stand-in for DPAPI and a faked SMTP send (512 tests in the whole suite). Not tried on the device: a real mail compared with `spy verify --expect` |
| v2 delivery (issue 18) | NFR-09, NFR-11, NFR-14 | Tests in `test_delivery.py`, `test_main.py` passed on the laptop on 2026-12-29 (492 in the whole suite), with a faked SMTP send. Device run on 2026-12-29 (`run --engine v2`, from the console log): incident queued 10.2 s and mail accepted 13.8 s after detection, and the owner received it. That is 1 of the 20 trials of NFR-03. Not tried on the device: a network loss, a restart with mail waiting, and a rejected password |
| CI for commit `3689536` | All | Not checked when this plan was written |
| Old files in the outbox from earlier runs | FR-08, FR-24 | Not checked. Expires after 7 days or with `erase --all` |

## 7. Future tests (planned, not yet written)

- **FR-16 to FR-25, v2.0:** fake sensor events for session lock, device arrival and process start; table-driven tests for rules; tamper cases for the hash chain; clock-injected tests for retention and the 100-per-day limit; a synthetic load test for NFR-04 (1,000 events in 10 s, none lost).
- **NFR-02 and NFR-03:** timed integration test for event to incident, and 20 live send trials on a working network.
- **NFR-05 and NFR-06:** a 10-minute performance sample while armed and idle.
- **NFR-13:** install and run from a standard account, with no elevation.
- **NFR-12 and FR-26 to FR-28, v2.1:** negative tests for the localhost API (missing token, wrong Host, wrong Origin, CORS requested, idle shutdown after 15 min), an ASVS Level 1 checklist, and a ZAP baseline against the local API.
- **Scans, planned:** Bandit, gitleaks and pip-audit in CI, once configured. Until then the secret test is the only secret check.

## 8. Entry and exit criteria

**To start a release test run:** the commit to be tagged is on `main`, CI is green for it, and the working tree is clean.

**To pass a release:**
- All Must requirements of the release pass their acceptance checks in the SRS. Each acceptance check is either an automated test named in section 6 of the SRS or a manual step in section 5 of this plan.
- Every manual step for the release is recorded as passed.
- Every gap in section 6 that the release depends on is closed or accepted in writing by the sponsor.
- No open High finding from scanners. This check cannot pass until a scanner is configured; see [charter section 6](project-charter.md#6-exit-gates).

## 9. Defect handling

1. Record the failure: the test name or the manual step, the date, the output, and the commit.
2. Write a failing test that shows it, or, for a manual-only defect, write a short note of the steps.
3. Commit the fix with its test, following the commit format in the owner's git rules.
4. Re-run the full suite and ruff. A fix is done when the suite is green and the manual step, if any, is repeated.

## 10. Roles

One person holds every role (charter section 4). The test plan is therefore not a second opinion. Its value is that the checks are written down before the change and can be repeated.
