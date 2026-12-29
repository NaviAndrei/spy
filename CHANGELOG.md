# Changelog

All notable changes to spy are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and version numbers
follow [Semantic Versioning](https://semver.org/).

Version 1.1.0 holds all work since the first commit, because no release existed
before it. Requirement IDs (FR-nn, NFR-nn) refer to
[the requirements](docs/sdlc/requirements-srs.md).

## [Unreleased]

### Added

- `python -m spy verify` checks the v2 database without changing it: the hash
  chain, the chain head, and the stored details, events and screenshots against
  their digests. It names the first broken incident and prints no incident
  content. `--expect SEQ HASH` compares it with values kept elsewhere, which
  also exposes removed newest records (FR-21, NFR-11).
- Alert mails of the v2 preview carry the incident number and its hash, as
  `X-Spy-Seq` and `X-Spy-Hash` headers and in the body (FR-21).

## [2.0.0-alpha.1] - 2026-12-29

A pre-release. The new engine is a preview behind `--engine v2`; without that
option spy runs as before. Preview data does not expire yet.

### Changed

- The monitoring banner is larger and no longer shows as soon as spy is armed.
  It appears at the first activity after the arming delay and stays until
  disarm (ADR-014 amended).

### Added

- `python -m spy run --engine v2`, a preview of the new engine, off by default.
  Input while armed becomes a sealed, encrypted incident in the v2 database:
  the screenshot is taken before any network call, and incidents are hash
  chained in sequence order. Disarm within the send delay cancels the incident
  and deletes its screenshot. An incident left unfinished by a stop is sealed
  and queued at the next start. Preview data does
  not expire and `erase --all` does not delete it (FR-03, FR-04, FR-06, FR-13,
  FR-16, FR-21).
- `spy/delivery.py`: the v2 preview now mails each released incident, on its
  own thread. A failed send is retried after 30 s, doubling to 600 s, and the
  attempts survive a restart. Every result is recorded in the audit table, and
  `status` shows how many wait and the latest error, naming a rejected App
  Password. If spy stops after the server accepted a mail and before that is
  saved, the mail is sent again. There is no daily email cap yet (NFR-09,
  NFR-11, NFR-14).
- `spy/rules.py`: reads and checks a TOML rules file (id, severity, `match` or
  `sequence`, `within_seconds`, `suppress_seconds`, `allow`). It rejects
  duplicate ids, unknown keys, wrong types, negative windows, an empty file and
  a file over 64 KiB. A bad file keeps the previous rules, or the built-in input
  and unlock rules at first start, and the error names the line or rule. The
  file hash is returned for the caller to record. The agent does not read the
  file yet, and the v2 preview applies only the built-in input rule; matching
  is a later issue (FR-20, NFR-16).
- `spy/events.py` and `spy/sensors/`: the event and sensor contract, a queue of
  at most 10,000 events that never blocks a sensor and reports how many it
  dropped, events from sensors kept only while armed, and an input sensor that
  turns the existing detector into `input.activity` events. Only the v2 preview
  uses them (FR-16, FR-04, NFR-04, NFR-15).
- `spy/store.py`, the v2 SQLite database: schema version 1, ordered forward
  migrations, refusal of a newer schema, a corrupt file moved aside, and the
  armed state written together with its audit row. Only the v2 preview uses the
  database, and `state.json` still holds the armed state (FR-16).
- `spy/chain.py`, the evidence chain: canonical SHA-256 hashing of sealed
  incidents (format version 1) and verification that names the first broken
  sequence number, tolerates records expired by retention and, given an
  expected newest hash, detects removed newest records. The v2 preview chains
  incidents; there is no `verify` command yet (FR-21).
- `spy/store.py` stores events, incidents, event links, screenshots and
  deliveries. Event attributes, incident details and screenshot files are
  encrypted for the current user, digests of the plaintext are kept for the
  chain, illegal incident status changes are refused and unreadable rows are
  skipped and reported. Only the v2 preview uses it (FR-16, FR-29, NFR-09).
- CI measures line coverage and fails when `spy/store.py`, `spy/chain.py` or
  `spy/rules.py` is under 80%, once each file exists (NFR-16).

## [1.1.0] - 2026-12-01

### Added

- Only one watcher runs per Windows user. A second `python -m spy run` exits
  and leaves the running watcher alone (FR-11).
- Screenshots are taken before any network call, so an alert with a slow or
  offline network still carries the picture. The location lookup is given up
  after a limit instead of holding the alert (FR-13).
- `python -m spy set-password` stores the Gmail App Password encrypted for the
  current Windows user. `set-password --from-config` moves an existing
  plain-text password out of `config.toml` (FR-14).
- `python -m spy status` reports whether the autostart shortcut is installed
  (FR-15).
- Automated checks in CI on every push to `main`: the ruff linter and the
  pytest suite, run on Windows.
- A CI security job on Ubuntu with three scanners: Bandit fails on medium and
  high findings in `spy/` and `tests/`, gitleaks scans the whole git history
  for secrets, and pip-audit checks the dependency lock file for known
  vulnerabilities.
- A hashed dependency lock file, `requirements.lock`, for Windows and Linux.
  CI installs the runtime packages with `pip install --require-hashes`, so a
  package that does not match its recorded hash fails the install.
- A `linux` CI job runs the test suite on Ubuntu with the same hashed lock.
  Windows-only tests are skipped, and each skip is listed in the job output.
  The job blocks merges to `main` on failure.

### Changed

- Changes to the armed state are made one at a time across processes. A
  disarm made while an alert is being recorded is no longer lost (FR-12).
- Mail is sent on a separate thread, so a slow mail server no longer delays
  detection of the next input (FR-13).
- The encrypted outbox holds unsent screenshots for at most 7 days, and log
  lines are dropped after 30 days (NFR-10).

### Fixed

- An unreadable or missing `state.json` no longer counts as disarmed. The
  running watcher keeps its last known state and logs a tamper error. `status`
  shows the armed state as UNKNOWN with the reason. The damaged file is kept as
  `state.json.bad` when it is repaired by `arm` or `disarm` (FR-12).
- Mail is sent only after the mail server's certificate and host name have been
  checked (NFR-19).
- Each input event raises at most one alert.
- A watcher that starts with a damaged state file now starts disarmed and says
  why.
- Input detection keeps working after the system's tick counter wraps around.

### Security

- The Gmail App Password is no longer needed in plain text. It is protected for
  the current Windows user with the Windows data protection API (FR-14).
- Unsent screenshots are encrypted on disk, and leftover files are removed after
  the retention period (part of FR-29 and FR-24).
- Log lines never contain the password or the public IP address, and email
  addresses are masked.

[Unreleased]: https://github.com/NaviAndrei/spy/compare/v2.0.0-alpha.1...HEAD
[2.0.0-alpha.1]: https://github.com/NaviAndrei/spy/compare/v1.1.0...v2.0.0-alpha.1
[1.1.0]: https://github.com/NaviAndrei/spy/releases/tag/v1.1.0
