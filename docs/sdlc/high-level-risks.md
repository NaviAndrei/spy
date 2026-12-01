# spy HIDS: Risk Register

Likelihood (L) and impact (I) are judgment scores from 1 to 5. Score = L × I. **High is 12 or more.** Threat IDs (T-nn) refer to the [threat model](system-design-sdd.md#4-threat-model). Requirement IDs refer to the [SRS](requirements-srs.md). The repository owner owns every risk.

## 1. Ranked risks

| Rank | ID | Type | Risk | L | I | Score | Mitigation | Release | Links |
|---|---|---|---|---|---|---|---|---|---|
| 1 | R-01 | Security | A person at the unlocked laptop disarms, quits or kills the agent | 4 | 4 | 16 | Screenshot first; short send delay; notices on cancel, disarm and unclean stop; lock the screen when away | v1.1, v2.0 | T-01, T-02, FR-13, FR-22 |
| 2 | R-05 | Technical | The alert path fails silently when needed: autostart missing (offline retry passed once on the device, 2026-11-29) | 3 | 5 | 15 | Live test at M1 and at every release; `status` reports autostart; monthly test email | v1.1 | T-13, FR-15 |
| 3 | R-06 | Schedule, compliance | One person writes, reviews and approves | 5 | 3 | 15 | Checklist, scanners, self-review within 24 h, ADRs, tagged releases. Residual risk accepted | all | OD-1 |
| 4 | R-02 | Compliance | A screenshot or location of another person is handled unlawfully | 3 | 4 | 12 | Own devices only, visible notice, retention limit, erase command, no keystroke content | v1.1, v2.0 | T-12, NFR-10, NFR-15 |
| 5 | R-03 | Security | Evidence on the device is read, altered or deleted | 3 | 4 | 12 | Off-device copy by email, encryption at rest, hash chain | v2.0 | T-03, T-04, FR-21 |
| 6 | R-04 | Security | The Gmail app password in `config.toml` is stolen | 3 | 4 | 12 | DPAPI encryption; dedicated sender account; revoke on suspicion | v1.1 | T-05, FR-14 |
| 7 | R-07 | Technical | The owner triggers alerts and starts ignoring them | 4 | 3 | 12 | Arm and send delays, cooldown, suppression, allowlist, two-signal rules, triage verdicts | v1, v2.0 | FR-03, FR-06, FR-20 |
| 8 | R-09 | Technical | Google restricts app passwords (it already advises against them [V]) or revokes one | 3 | 4 | 12 | Show the last send failure in the tray; replaceable notifier; monthly test | v1.1, v2.0 | T-13, OD-6 |
| 9 | R-16 | Technical | The laptop is offline or taken before the alert leaves | 3 | 4 | 12 | Persistent queue, retry, protect the first incidents from eviction. Theft with no network is accepted | v1, v2.0 | T-07, NFR-09 |
| 10 | R-10 | Technical | Nothing is seen on the lock screen | 5 | 2 | 10 | Accepted; unlock notices and input after unlock cover the moment of access | v2.0 | FR-17 |
| 11 | R-15 | Technical | Two instances, or the CLI and agent writing state together, produce a wrong armed state | 3 | 3 | 9 | Single-instance lock; transactional state | v1.1 | T-08, FR-11, FR-12 |
| 12 | R-08 | Technical | Antivirus flags the agent as spyware or a keylogger [U] | 2 | 4 | 8 | The Windows path uses no keyboard hooks [V]; install `pynput` only off Windows; run from source | v1.1 | ADR-007 |
| 13 | R-11 | Technical | Queue overflow drops the earliest, most useful evidence (v1 drops the oldest first [V]) | 2 | 4 | 8 | Never drop the first 5 unsent incidents; raise the cap to 100 | v2.0 | T-09, NFR-09 |
| 14 | R-12 | Schedule | Milestones slip for lack of time | 4 | 2 | 8 | v1.1 and v2.0 each stand alone; v2.1 can be dropped | all | |
| 15 | R-13 | Security | A compromised dependency runs with the user's rights | 2 | 4 | 8 | In place: hashed lock file `requirements.lock` (installed with `--require-hashes`), pip-audit on the lock in CI, few dependencies. Dependabot alerts and security updates enabled 2026-12-01. Planned: version and hash pins for dev tools | v1.1 | T-10 |
| 16 | R-14 | Security | A web page or local program reaches the review API | 2 | 4 | 8 | Off by default, token, Host and Origin checks, no CORS | v2.1 | T-11, NFR-12 |
| 17 | R-17 | Schedule | Free-tier terms change | 2 | 2 | 4 | Gates also run locally | all | |
| 18 | R-18 | Security | Mail was sent without verifying the server certificate. **Fixed 2026-11-29**; left over: an app password used on an untrusted network before the fix may be known | 1 | 4 | 4 | Verifying TLS context, covered by tests; revoke and reissue the password if it was used on such a network | v1.1 | T-06, NFR-19 |

## 2. Code-level findings behind these risks

Found by reading the code on 2026-11-29. Except for the certificate check, which now has tests, none was reproduced by an attack or a failing test.

| Finding | Where | Label | Risk |
|---|---|---|---|
| `starttls()` was called without a context, so certificate and host name checks were off. **Fixed 2026-11-29** | `spy/notifier.py` | [V] | R-18 |
| No single-instance guard; a second `run` disarms and both instances can send. **Fixed 2026-11-30** (ADR-015) | `spy/__main__.py` | [I] | R-15 |
| State is read, changed and written without a lock, so recording an alert can undo a disarm made at the same moment. **Fixed 2026-12-01** (FR-12): every read and write holds `state.lock` | `spy/state.py` | [I] | R-15 |
| An unreadable state file counts as disarmed. **Fixed 2026-12-01** (FR-12): the last known state is kept and reported. A valid hand edit, or deletion while spy is stopped, is still not detected (FR-22) | `spy/state.py` | [V] | R-01 |
| The IP lookup runs before the screenshot, delaying capture when the network is slow. **Fixed 2026-11-30** (FR-13) | `spy/service.py`, `spy/capture.py` | [V] order; delay size [I] | R-01 |
| The app password is stored in plain text. **Partly fixed 2026-11-30**: `set-password` stores it with DPAPI; a plain-text line still works, with a warning, until v2.0 | `spy/config.py`, `spy/vault.py` | [V] | R-04 |
| Unsent screenshots have no age limit and are not encrypted. **Fixed 2026-11-30**: encrypted with DPAPI, deleted after 7 days while spy runs | `spy/outbox.py` | [V] | R-02, R-03 |
| Sending blocks the detection loop. **Fixed 2026-11-30** (FR-13) | `spy/service.py` | [V] | R-01 |
| Dependencies used minimum versions only. **Fixed 2026-12-01**: `requirements.lock` pins versions and hashes; dev tools are still pinned by version only | `requirements.txt`, `requirements.lock` | [V] | R-13 |

## 3. Residual risks to accept (need sponsor sign-off)

- An attacker with administrator rights can defeat the agent completely.
- A quick intruder can still cancel an alert or kill the process. The design makes this visible, not impossible.
- DPAPI encryption does not stop code running as the same user.
- Theft of a laptop that never reconnects loses unsent evidence.
- There is no independent human review (R-06).
