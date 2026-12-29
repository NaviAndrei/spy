# spy HIDS: Software Requirements Specification

| Field | Value |
|---|---|
| Status | Signed off 2026-11-29 |
| Date | 2026-11-29 |
| Phase | 2, Requirements (Business Analyst and Product Owner views, with End User, QA Lead and AppSec input) |

Related: [Charter](project-charter.md) · [Scope](project-scope.md) · [Risks](high-level-risks.md) · [Design](system-design-sdd.md)

**Terms.** *Event*: one observation from a sensor. *Incident*: an event, or a set of events, that matched a rule and is evidence to be delivered. *Armed*: the owner has asked for monitoring.

**Priority** uses MoSCoW: M must, S should, C could. **Status:** *Partly* means the v1 code covers the part the note names. *Implemented* means the code exists and the repository's tests pass, though not every path has a test; it does not mean it was verified on a live armed run (see [scope section 1](project-scope.md#1-starting-point-v1-in-the-repository-today)).

## 1. Functional requirements

| ID | Requirement | P | Release | Status | Story |
|---|---|---|---|---|---|
| FR-01 | Arm and disarm from the tray and the CLI | M | v1 | Implemented | US-01 |
| FR-02 | Always start disarmed | M | v1 | Implemented | US-01 |
| FR-03 | Ignore input during a configurable arming delay (default 10 s) | M | v1 | Implemented | US-01 |
| FR-04 | While armed, detect new keyboard or mouse input; one alert per input event; 60 s default cooldown | M | v1 | Implemented | US-02 |
| FR-05 | Capture time, hostname, public IP, approximate location and a screenshot; send without the screenshot if capture fails | M | v1 | Implemented | US-02 |
| FR-06 | Hold the alert for a configurable delay (default 10 s); disarm during the delay cancels it | M | v1 | Implemented | US-03 |
| FR-07 | Email the alert through Gmail over STARTTLS; provide `test-email` | M | v1 | Implemented | US-02 |
| FR-08 | Keep unsent alerts on disk and retry with backoff (30 s doubling to 600 s) | M | v1 | Implemented | US-04 |
| FR-09 | `status` shows armed state, last alert, watcher liveness, last send result and pending count | M | v1 | Implemented | US-05 |
| FR-10 | Write rotating structured logs with address redaction and crash capture | S | v1 | Implemented | US-06 |
| FR-11 | Run at most one agent per user session | M | v1.1 | Implemented | US-07 |
| FR-12 | Change state transactionally; unreadable state must be reported and must not silently disarm | M | v1.1 | Implemented and verified on the device 2026-12-01 (M7, M8): the tamper event is a log line; emailing it is FR-22 | US-07 |
| FR-13 | Take the screenshot before any network call, and send mail off the detection loop | M | v1.1 | Implemented | US-08 |
| FR-14 | Store the email credential encrypted for the current user, never in `config.toml` | M | v1.1 | Partly: `set-password` stores it with DPAPI; a plain-text line in `config.toml` still works, with a warning, until v2.0. **Sponsor waiver for v1.1.0, 2026-12-01:** the fallback stays in v1.1.0 | US-09 |
| FR-15 | `status` reports whether autostart is installed | M | v1.1 | Implemented and verified on the device 2026-12-01 (M1, M9) | US-05 |
| FR-16 | Store events and incidents in a local database; record sensor events only while armed | M | v2.0 | Partly: used only by the `spy run --engine v2` preview, which records input events while armed; v1 data is not migrated | US-10 |
| FR-17 | Detect session lock, unlock and logoff. Record the start of the agent in a new session (session id and time) as the logon | M | v2.0 | Planned | US-11 |
| FR-18 | Detect device arrival and removal | M | v2.0 | Planned | US-11 |
| FR-19 | Detect process starts by polling (short-lived processes may be missed) | C | v2.0 | Planned | US-12 |
| FR-20 | Evaluate a local rules file with severity, correlation window, suppression window and allowlist | M | v2.0 | Rules file is read and checked (`spy/rules.py`); matching, suppression and allowlist are not applied yet | US-13 |
| FR-21 | Hash-chain incidents, put sequence number and hash in each alert, provide `verify` | M | v2.0 | Partly: the `--engine v2` preview chains each incident it seals, puts number and hash in the alert, and `verify` checks the database; not yet checked with a real mail on the device | US-14 |
| FR-22 | Report a cancelled alert, a disarm after an incident, an unclean stop and a state change made outside spy | S | v2.0 | Planned | US-15 |
| FR-23 | Send at most 100 alert emails in any 24 hours, then one summary | M | v2.0 | Planned | US-16 |
| FR-24 | Delete local evidence after the retention period; provide `erase` for one incident or all | M | v2.0 | Partly: v1 queue expiry and `erase --all` | US-17 |
| FR-25 | Export selected incidents to a folder | C | v2.0 | Planned | US-18 |
| FR-26 | Offer an on-demand local review screen listing and showing incidents | S | v2.1 | Planned | US-19 |
| FR-27 | Record a triage verdict (real, false alarm, owner) with a note | S | v2.1 | Planned | US-19 |
| FR-28 | Erase an incident's evidence from the review screen | S | v2.1 | Planned | US-20 |
| FR-29 | Encrypt stored screenshots and incident details for the current user | M | v2.0 | Partly: v1 queue encrypted; v2 database records encrypted, used by the `--engine v2` preview | US-09 |

**Changed after the sign-off, 2026-12-16, at the owner's request:** FR-17 no longer asks for a logon notice. In the [spike for issue 13](feasibility.md#22-decision-for-issues-8-and-9-and-change-to-fr-17), a program started from the Startup folder began minutes after the logon, so there was no notice left for it to receive.

v2.0 also stops reading the app password from `config.toml` (the v1.1 fallback of FR-14 is removed). It changes v1 behaviour in three further places: a sent screenshot is kept locally until retention expires (v1 deletes it), a cancelled alert leaves a record without the screenshot (v1 leaves nothing), and unsent evidence expires (v1 has done this since 2026-11-30: screenshot after 7 days, entry after 30).

## 2. Non-functional requirements

Numeric targets are proposals and are **[U]** until measured on the target laptop.

| ID | Area | Requirement | Verification | Release | Risks |
|---|---|---|---|---|---|
| NFR-01 | Latency, capture | Screenshot written within 1.0 s of the triggering input, 95th percentile | 50 timed trials; spike S4 first. **Result 2026-12-01, capture only** (`take_screenshot()`, n=50): min 0.164 s, median 0.172 s, p95 0.183 s, max 0.266 s. Met for the capture call; not yet timed from a real keypress | v1.1 | R-01 |
| NFR-02 | Latency, detection | Session or device event becomes a stored incident within 2 s, 95th percentile | Timed integration test | v2.0 | R-01 |
| NFR-03 | Latency, delivery | On a working network, the mail server accepts the alert within the send delay plus 30 s, 95th percentile | 20 live trials | v2.0 | R-16 |
| NFR-04 | Throughput | Accept 1,000 events in 10 s with none lost | Synthetic sensor load test | v2.0 | R-07 |
| NFR-05 | CPU | Under 1% of one logical core, averaged over 10 min armed and idle | Performance counter sample | v2.0 | |
| NFR-06 | Memory | Working set under 150 MB | Same sample | v2.0 | |
| NFR-07 | Disk | Evidence capped at 500 MB, database at 50 MB, logs at about 6 MB. At the cap, delete sent evidence first, oldest first | Fill test with small caps | v2.0 | R-11 |
| NFR-08 | Availability | No server uptime target. Heartbeat gaps under 1% of logged-in time over a 4-week trial; every unclean stop while armed is reported at the next start; a failing detection step never stops the agent | Log analysis; kill test; existing step-failure test | v2.0 | R-01, R-05 |
| NFR-09 | Reliability | No incident is lost across restart or up to 7 days offline, for up to 100 unsent incidents. Beyond 100, never drop the first 5 unsent | Offline and restart tests | v2.0 | R-11, R-16 |
| NFR-10 | Retention | Screenshots 7 days (OD-2), events and incident records 30 days | Clock-injected test | v2.0 | R-02 |
| NFR-11 | Secrets and logs | No password, token, screenshot or public IP in logs; email addresses masked | Log scan test | v1.1 | R-04 |
| NFR-12 | API security | Loopback only, off by default, per-launch token, Host and Origin checked, no CORS, idle shutdown after 15 min. Meets the applicable OWASP ASVS 5.0.0 Level 1 items | Negative tests, ZAP baseline, ASVS checklist | v2.1 | R-14 |
| NFR-13 | Least privilege | Install and run without elevation | Test from a standard account | all | R-08 |
| NFR-14 | Audit evidence | Every arm, disarm, configuration load, erase and delivery result is recorded with a time | Inspect database after a scripted session | v2.0 | R-06 |
| NFR-15 | Privacy | Collect no keystroke content; record sensor events only while armed; document a visible monitoring notice; erasure within one command | Code review; US-17 | v2.0 | R-02 |
| NFR-16 | Maintainability | CI under 10 min; at least 80% line coverage for rules, store and chain modules | CI report | v1.1 CI, v2.0 coverage | R-06 |
| NFR-17 | Cost | $0 cash per month | Monthly check of [budget](budget.md) | all | R-17 |
| NFR-18 | Portability | Core tests pass on Linux and Windows | CI matrix. Windows job and a `linux` job (pytest on Ubuntu) exist. The `linux` job went green on GitHub run 46647517071 (2026-12-01) and now blocks merges. Met for the Windows and Linux test suites; Linux checked on GitHub only, not on a Linux laptop | v1.1 | |
| NFR-19 | Transport | Verify the server certificate and host name for mail and lookups; on failure send nothing and report it | `test_server_certificate_is_verified_before_login`; one-off run against a local untrusted server passed 2026-11-29 | v1 (implemented) | R-18 |

## 3. Hard constraints

| ID | Constraint | Verification |
|---|---|---|
| C-01 | Normal user rights only; no drivers, services or admin setup | NFR-13 test |
| C-02 | No server or cloud backend of our own | Architecture review |
| C-03 | $0 cash | NFR-17 |
| C-04 | Windows 11 with an interactive desktop; Python 3.11 or later | CI and release smoke test |
| C-05 | The lock screen and secure desktop cannot be captured or observed | Documented in README |
| C-06 | Only on devices the owner owns and controls; never employer-managed | Documented; owner attests at release |
| C-07 | New runtime dependencies need an ADR | Review checklist |

## 4. User stories and acceptance criteria

All stories are told by the laptop owner.

### US-01 Arm and leave (M; FR-01, FR-02, FR-03)
*I want to arm spy and walk away without triggering it.*
- **Given** spy was armed when it last stopped, **when** it starts, **then** it is disarmed.
- **Given** it is disarmed, **when** I use the keyboard, **then** no incident is created.
- **Given** I just armed with a 10 s delay, **when** I move the mouse 5 s later, **then** nothing is created.
- **Given** I armed from the tray, **when** I run `status`, **then** it shows armed.

### US-02 Get alerted with evidence (M; FR-04, FR-05, FR-07)
- **Given** armed and past the delay, **when** someone moves the mouse, **then** I receive one email with time, hostname, IP, location and screenshot.
- **Given** an alert was just sent, **when** input continues within the cooldown, **then** no second email is sent.
- **Given** screenshot capture fails, **when** an alert is created, **then** the email is sent and says the capture failed.
- **Given** the location lookup fails, **when** an alert is created, **then** the fields read "unavailable" and the alert is still sent.
- **Given** a valid configuration, **when** I run `test-email`, **then** I receive the test message.

### US-03 Cancel my own trigger (M; FR-06)
- **Given** an alert is being held, **when** I disarm before the delay ends, **then** no screenshot is sent or kept.
- **Given** an alert is being held, **when** the delay ends while armed, **then** it is sent.

### US-04 Lose no alert while offline (M; FR-08)
- **Given** the network is down, **when** an alert is due, **then** it stays on disk and is retried with growing intervals.
- **Given** an unsent alert, **when** spy restarts and the network is back, **then** it is sent once.
- **Given** a corrupt queue entry, **when** the queue is read, **then** it is set aside and the others still send.

### US-05 Know it is working (M; FR-09, FR-15)
- **Given** the agent is running, **when** I run `status`, **then** it shows running, the pending count and the last send result.
- **Given** the agent stopped, **when** I run `status`, **then** it shows not running.
- **Given** autostart is missing, **when** I run `status`, **then** it says autostart is not installed.

### US-06 Diagnose a problem (S; FR-10)
- **Given** a send fails, **when** I read the log, **then** I see the error and alert ID, with addresses masked.
- **Given** the watcher thread crashes under `pythonw`, **then** the log holds the traceback.

### US-07 Trust the armed state (M; FR-11, FR-12)
- **Given** one agent is running, **when** I start another, **then** it exits with a message and does not change state.
- **Given** a disarm happens while an incident is being recorded, **then** the state ends disarmed.
- **Given** the state store cannot be read while armed, **then** the agent stays armed from its last known value and records a tamper event.
- **Given** the state store is unreadable at startup, **then** the agent starts disarmed and says why.

### US-08 Photograph before delay (M; FR-13)
- **Given** the IP service hangs, **when** input is detected, **then** the screenshot is still taken within NFR-01.
- **Given** the mail server hangs during a send, **when** input is detected, **then** the screenshot is still taken within NFR-01.

### US-09 Protect my credential and evidence (M; FR-14, FR-29)
- **Given** I run `set-password`, **then** the value is read without echo and stored encrypted.
- **Given** a `config.toml` still holds `app_password`, **when** spy starts, **then** it tells me to migrate and never logs the value.
- **Given** the encrypted blob is copied to another Windows account, **when** read there, **then** decryption fails with a clear error.
- **Given** a stored incident (v2.0), **when** its evidence file and details are read directly from disk, **then** neither is readable plaintext.

### US-10 Keep a record (M; FR-16)
- **Given** armed, **when** a sensor fires, **then** the event is stored with time, sensor and type.
- **Given** disarmed, **when** a USB stick is inserted, **then** no sensor event is stored.
- **Given** pending v1 alerts exist, **when** v2.0 first starts, **then** they are imported once and still sent.

### US-11 Notice sessions and devices (M; FR-17, FR-18)
- **Given** armed, **when** the session is unlocked, **then** an incident is created by the unlock rule.
- **Given** armed, **when** a USB storage device is inserted, **then** an incident names the device class and ID.
- **Given** a sensor fails to start, **then** the other sensors run and `status` shows the failed one.

### US-12 Notice new programs (C; FR-19)
- **Given** armed with the process rule on, **when** a program not on the allowlist starts and runs for more than 5 s, **then** an event records its name and path.
- **Given** the process path cannot be read, **then** the event is stored with the name only.

### US-13 Tune out noise (M; FR-20)
- **Given** a device on the allowlist, **when** inserted, **then** no incident.
- **Given** a 5 min suppression window, **when** the same rule matches twice within it, **then** one incident.
- **Given** a two-signal rule, **when** only one signal arrives within the window, **then** no incident.
- **Given** an invalid rules file, **when** loaded, **then** the previous valid rules stay active and the error names the line or rule.

### US-14 Check that evidence is intact (M; FR-21)
- **Given** an untouched store, **when** I run `verify`, **then** it reports OK with the range checked.
- **Given** a record was edited or removed from the middle, **when** I run `verify`, **then** it names the first broken sequence number.
- **Given** the newest records were removed, **when** I run `verify --expect <seq> <hash>` with values from my last email, **then** it reports the mismatch.
- **Given** retention removed old records, **when** I run `verify`, **then** it passes from the oldest retained record.

### US-15 See tampering (S; FR-22)
- **Given** an alert is held, **when** disarm cancels it and notices are on, **then** I get a text-only notice.
- **Given** the agent was killed while armed, **when** it next starts, **then** I get a notice with the last heartbeat time.
- **Given** the stored state changes without a spy command, **then** a tamper incident is created.

### US-16 Not be flooded (M; FR-23)
- **Given** 100 alert emails in 24 hours, **when** another incident occurs, **then** it is stored, and a single summary email is sent for the excess.

### US-17 Control retention (M; FR-24)
- **Given** a screenshot older than 7 days, **when** the cleanup runs, **then** the file is deleted and the incident record notes it.
- **Given** I run `erase <incident>`, **then** its screenshot is deleted, its record remains, and `verify` still passes.
- **Given** I run `erase --all` and confirm, **then** no evidence files remain.

### US-18 Export (C; FR-25)
- **Given** an incident, **when** I run `export <id> <folder>`, **then** the folder holds its record, screenshot and hash.

### US-19 Review incidents (S; FR-26, FR-27)
- **Given** I choose "Review incidents" in the tray, **then** a browser opens a page listing incidents newest first.
- **Given** a request without the token, or with a foreign Host or Origin header, **then** it is refused.
- **Given** an open incident, **when** I mark it "owner" with a note, **then** the verdict persists after restart.
- **Given** 15 minutes without requests, **then** the review server stops.

### US-20 Erase from the screen (S; FR-28)
- **Given** an incident page, **when** I choose erase and confirm, **then** the result matches US-17.

## 5. Compliance control mapping

Design intent for "audit-ready"; no certification is claimed. Control titles come from secondary sources and general knowledge, not the standard texts, so treat the mapping as **[U]** until checked.

| Control | Topic | How it is met | Evidence |
|---|---|---|---|
| SOC 2 CC3 | Risk assessment | Risk register and threat model | [Register](high-level-risks.md), [SDD section 4](system-design-sdd.md#4-threat-model), review dates |
| SOC 2 CC6 | Logical access | User-only credential encryption, API token | NFR-11, NFR-12 test results |
| SOC 2 CC7 | Monitoring and incidents | Incidents, health, logs, triage | Database, logs, NFR-14 |
| SOC 2 CC8.1 | Change management | Definition of Ready, ADRs, CI, tags | Tickets, commit history, CI runs |
| SOC 2 CC5 | Segregation of duties not possible | Compensating controls (OD-1) | Signed checklists |
| ISO 27001 A.5.34 | Privacy and personal data | Minimisation, retention, erase | NFR-10, NFR-15 |
| ISO 27001 A.8.15 | Logging | Structured logs, audit records | FR-10, NFR-14 |
| ISO 27001 A.8.16 | Monitoring activities | The product itself, plus health | FR-09, FR-16 |
| ISO 27001 A.8.25, A.8.28, A.8.29 | Secure development, coding, testing | Threat model, scanners, tests | CI results |
| GDPR Art. 5(1)(c), (e) | Minimisation, storage limitation | Armed-only events, retention | NFR-10, NFR-15 |
| GDPR Art. 13 | Transparency | Visible notice on the device | Photo or screenshot of notice |
| GDPR Art. 17 | Erasure | `erase`; mailbox copies deleted by hand | US-17; written procedure |
| GDPR Art. 32 | Security of processing | Encryption, verified TLS, least privilege | FR-29, NFR-13, NFR-19 |

Manual duty: delete alert emails from the mailbox after 30 days unless they are evidence in an open matter. The software cannot enforce this.

## 6. Traceability

Test names without a path suffix exist in the repository today. "Planned" tests must be written with the requirement.

| FR | Story | Verification | Risks |
|---|---|---|---|
| FR-01 | US-01 | `test_arm_and_disarm_roundtrip`; tray: manual, reported passed 2026-11-29 ([not corroborated](project-scope.md#1-starting-point-v1-in-the-repository-today)) | R-05 |
| FR-02 | US-01 | `test_run_starts_disarmed_even_if_left_armed` | R-07 |
| FR-03 | US-01 | `test_input_during_arm_delay_is_ignored`; v2 preview: `test_input_during_the_arming_delay_is_ignored` | R-07 |
| FR-04 | US-02 | `test_single_input_alerts_only_once`, `test_new_input_respects_cooldown`, `test_last_activity_survives_tick_wraparound`; v2 preview: `test_one_alert_per_input_event_and_a_cooldown`, `test_input_during_the_cooldown_alerts_when_it_ends` | R-05 |
| FR-05 | US-02 | `test_each_alert_looks_up_the_location_again`, `test_build_message_with_screenshot`, `test_screenshot_uses_no_deprecated_call`; real capture: manual | R-05 |
| FR-06 | US-03 | `test_alert_waits_for_the_delay`, `test_disarm_during_delay_cancels_and_deletes`; v2 preview: `test_the_incident_is_released_after_the_send_delay`, `test_disarm_within_the_send_delay_cancels_and_keeps_no_screenshot`, `test_a_quick_disarm_and_arm_between_two_looks_still_cancels`, `test_disarm_while_capturing_seals_then_cancels` | R-07, R-01 |
| FR-07 | US-02 | `test_send_alert_uses_gmail_smtp_with_starttls_and_login`, `test_server_certificate_is_verified_before_login` | R-09 |
| FR-08 | US-04 | `test_failed_send_is_retried_with_backoff_even_after_disarm`, `test_held_alert_survives_a_restart`, `test_outbox_is_capped_and_skips_corrupt_entries`, `test_corrupt_entry_does_not_keep_its_screenshot`, `test_failed_store_leaves_no_screenshot` | R-16 |
| FR-09 | US-05 | `test_heartbeat_roundtrip_and_stop`; command output: planned | R-05 |
| FR-10 | US-06 | `test_json_lines_with_extra_fields_and_redaction`, `test_non_string_fields_are_redacted`, `test_logging_the_config_does_not_reveal_the_password`, `test_thread_crash_is_logged`, `test_log_lines_older_than_30_days_are_dropped`, `test_a_line_expires_at_exactly_30_days`, `test_log_that_cannot_be_rewritten_is_reported_once_and_retried` | R-05 |
| FR-11 | US-07 | `test_second_run_exits_without_changing_anything`, `test_second_lock_is_refused_until_the_first_is_released`, `test_lock_of_a_killed_process_is_free_again`, `test_lock_file_left_by_an_earlier_run_does_not_block`, `test_run_releases_the_lock_when_it_ends`, `test_run_refuses_if_the_lock_file_cannot_be_used` | R-15 |
| FR-12 | US-07 | `test_disarm_waits_for_a_record_in_progress`, `test_concurrent_processes_keep_the_disarm`, `test_disarm_during_capture_is_not_sent`, `test_quick_disarm_and_rearm_cancels_the_held_alert`, `test_bad_content_keeps_the_last_state`, `test_a_file_that_disappears_keeps_the_last_state`, `test_a_bad_file_keeps_watching_and_is_not_overwritten`, `test_tamper_is_logged_once_per_problem`, `test_run_with_a_bad_file_starts_disarmed_and_says_why`, `test_status_reports_unknown`; on the device: not verified | R-15 |
| FR-13 | US-08 | `test_screenshot_is_stored_before_any_network_call`, `test_new_screenshot_is_stored_while_the_network_hangs`, `test_alert_is_not_sent_before_its_lookup_ends`, `test_sender_leaves_an_alert_that_can_still_be_cancelled`, `test_cancel_during_the_lookup_leaves_nothing`, `test_restart_before_the_lookup_sends_without_it`, `test_lookup_that_never_answers_is_given_up`, `test_stop_does_not_wait_for_a_stalled_send`; v2 preview: `test_a_hanging_lookup_delays_neither_the_screenshot_nor_a_disarm`; timing on the device: not measured | R-01 |
| FR-14 | US-09 | `test_stored_password_reads_back_and_is_not_readable_on_disk`, `test_set_password_stores_what_was_typed`, `test_set_password_never_reads_without_a_console`, `test_from_config_moves_the_password_and_keeps_the_rest`, `test_unreadable_store_does_not_fall_back_to_plain_text`, `test_start_log_names_interpreter_and_source_but_no_value`, `test_pythonw_can_read_the_stored_password`; on the device: the owner reported a successful send after a restart on 2026-11-30, not checked against the log, so reading it at logon is not verified; another account: simulated with damaged data | R-04 |
| FR-15 | US-05 | `test_status_says_autostart_is_not_installed`, `test_status_says_autostart_is_installed`, `test_a_folder_with_the_shortcut_name_does_not_count`, `test_status_says_unknown_off_windows`, `test_installer_writes_the_shortcut_that_status_looks_for` | R-05 |
| FR-16 | US-10 | `test_fresh_open_creates_every_table_and_records_the_version`, `test_nothing_is_readable_on_disk_and_it_reads_back_exactly`, `test_only_the_lifecycle_transitions_are_accepted`, `test_a_hundred_unsent_incidents_are_still_due_after_reopening` (also NFR-09, restart only); armed-only recording: `test_disarmed_events_from_sensors_that_watch_the_user_are_not_kept`, `test_a_self_event_is_stored_while_disarmed`; input sensor: `test_each_new_input_time_gives_one_event`; NFR-04: `test_a_thousand_events_in_ten_seconds_are_all_delivered`, `test_full_queue_does_not_block_and_reports_the_count_once_there_is_room`; v2 preview: `test_input_after_the_arming_delay_becomes_one_sealed_held_incident`, `test_only_own_events_are_recorded_while_disarmed`, `test_run_engine_from_input_to_a_queued_incident`, `test_what_a_stop_left_behind_is_sealed_and_queued`, `test_without_the_flag_the_v1_watcher_runs_and_no_v2_database_appears`; planned: v1 migration | R-03 |
| FR-17, FR-18 | US-11 | Planned: fake notices; manual on device | R-10 |
| FR-19 | US-12 | Planned | R-07 |
| FR-20 | US-13 | `test_a_valid_file_gives_typed_rules_and_the_file_hash`, `test_an_invalid_file_after_a_valid_one_keeps_the_previous_rules`, `test_no_valid_file_at_first_start_uses_the_builtin_rules`, `test_bad_rules_are_rejected_with_a_message_that_names_the_problem` (matching and suppression: planned, issue 19) | R-07 |
| FR-21 | US-14 | `test_sealing_chains_the_incident_and_moves_the_head`, `test_sealing_a_later_incident_seals_the_earlier_one_first`, `test_an_incident_lost_on_the_way_to_sealing_is_sealed_later`, the chain tests in `test_chain.py`, the `verify` and tamper cases in `test_verify.py`, `test_the_mail_is_given_the_stored_number_and_hash` | R-03 |
| FR-22 | US-15 | Planned: cancel, kill, external change | R-01 |
| FR-23 | US-16 | Planned: clock-injected | R-07, R-09 |
| FR-24 | US-17 | `test_screenshot_expires_after_7_days_and_the_entry_after_30`, `test_leftover_files_expire`, `test_sender_purges_before_sending_and_not_on_every_poll`, `test_erase_all_removes_everything_and_reports_it`, `test_erase_needs_a_clear_yes`; planned: per-incident erase | R-02 |
| FR-25 | US-18 | Planned | R-02 |
| FR-26, FR-27 | US-19 | Planned: API contract and negative tests, ZAP | R-14 |
| FR-28 | US-20 | Planned | R-02 |
| FR-29 | US-09 | `test_nothing_readable_on_disk_and_it_survives_a_restart`, `test_damaged_data_is_refused`, `test_undecryptable_details_are_set_aside_not_sent`, `test_encryption_failure_writes_nothing_but_keeps_the_alert`, `test_plaintext_entry_from_an_earlier_version_is_encrypted`; database: `test_nothing_is_readable_on_disk_and_it_reads_back_exactly`, `test_real_dpapi_is_the_default_and_round_trips` (Windows), `test_encryption_failure_keeps_the_records_and_writes_no_plaintext`, `test_undecryptable_rows_are_skipped_and_reported`, `test_unreadable_evidence_does_not_stop_the_others`; v2 preview: `test_encryption_failure_stores_no_plaintext_and_still_seals` | R-03 |
| NFR-09, NFR-11, NFR-14 (v2 delivery) | US-04 | `test_a_due_incident_is_mailed_once_and_marked_sent`, `test_failed_sends_follow_the_backoff_up_to_its_limit`, `test_what_was_unsent_at_a_restart_is_sent_once_each`, `test_an_authentication_failure_is_retried_and_leaks_nothing`, `test_a_stalled_send_blocks_neither_a_new_incident_nor_a_cancel`, `test_status_shows_what_v2_still_has_to_send`; one real mail on the device on 2026-12-29; NFR-03: 1 of 20 trials | R-16 |
| NFR-15 (notice) | US-09, US-17 | `test_notice_appears_on_activity_and_stays_until_disarm`, `test_notice_says_what_is_recorded_and_sent`; on screen: manual | R-02 |

## 7. Exit gate

| Check | PO | BA | Tech Lead | QA |
|---|---|---|---|---|
| Every FR has a story with Given/When/Then criteria | [x] | [x] | | [x] |
| Every NFR has a number or a yes/no test | | [x] | [x] | [x] |
| Negative and failure cases are covered | | | [x] | [x] |
| Priorities and release split agreed | [x] | [x] | | |
| Constraints are accepted | [x] | | [x] | |
| Open decisions OD-2, OD-3, OD-5, OD-6 closed | [x] | | [x] | |
| Spikes S1 to S4 scheduled, each with a fallback | | | [x] | [x] |
| Signature and date | NaviAndrei, 2026-11-29 | NaviAndrei, 2026-11-29 | NaviAndrei, 2026-11-29 | NaviAndrei, 2026-11-29 |

One person signed every role, on the day the document was written. Entered on the owner's instruction.
