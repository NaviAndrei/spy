# spy HIDS: System Design Document

| Field | Value |
|---|---|
| Status | Signed 2026-11-29 with four checks open (section 6) |
| Date | 2026-11-29 |
| Phase | 3, Design (Software Architect and UI/UX Designer views, with Tech Lead, Security Engineer and PO input) |

Related: [Charter](project-charter.md) · [Scope](project-scope.md) · [Requirements](requirements-srs.md) · [Risks](high-level-risks.md) · [Feasibility](feasibility.md)

This describes the v2.x target. Section 3.1 marks what exists today.

## 1. Design drivers

| Driver | Consequence |
|---|---|
| Normal user rights only (C-01) | User-session process; Windows notifications, not drivers or audit logs |
| No backend, $0 (C-02, C-03) | Embedded storage; the mailbox is the only off-device copy |
| The intruder may share the session (R-01) | Capture first, send early, make tampering visible |
| Captured people have rights (R-02) | Minimise, expire, erase |
| One maintainer (R-06) | Few moving parts, standard library first |

## 2. High-level design

### 2.1 Architecture: modular monolith, one process per device

| Option | Verdict |
|---|---|
| **Modular monolith** | Chosen. One thing to install, start, watch and secure; no inter-service traffic to protect |
| Microservices | Rejected. One user and one device give no scaling or team-boundary reason; every extra process is another thing an intruder can stop and another channel to secure |
| Windows service plus user helper | Rejected for now. Harder to kill, but needs admin to install, and a service cannot see the desktop |

### 2.2 Deployment topology

There is no cloud runtime. The only cloud services are third parties and CI.

```mermaid
flowchart TB
  subgraph Dev["Developer laptop"]
    Hook["planned pre-push gate: tests, Bandit, gitleaks"]
  end
  subgraph GH["GitHub (public repository)"]
    CI["Actions: Windows runner (today); Linux container (planned)"]
    Tag["Release tag"]
  end
  subgraph Target["Each owned laptop"]
    Agent["spy agent, started at logon from source"]
    Store[("SQLite, evidence, logs")]
    Agent --> Store
  end
  Hook --> CI --> Tag
  Tag -->|git pull, install script| Agent
  Agent -->|SMTP 587 STARTTLS| Gmail["Gmail"]
  Agent -->|HTTPS| IPInfo["ipinfo.io"]
```

Laptops do not talk to each other. Each has its own chain and database.

### 2.3 Data flow

```mermaid
sequenceDiagram
  participant S as Sensor
  participant E as Engine
  participant C as Capture and seal
  participant DB as SQLite
  participant M as Sender
  participant G as Gmail
  S->>E: event
  E->>DB: store event (armed only)
  E->>E: rules: match, correlate, suppress
  E->>E: take screenshot
  E->>DB: incident (capturing)
  E->>C: enrich incident
  C->>C: IP lookup, encrypt evidence
  C->>DB: seal hash, incident (held)
  Note over DB: disarm before the delay ends cancels
  M->>DB: take due deliveries
  M->>G: alert with sequence number and hash
  G-->>M: accepted
  M->>DB: sent
```

### 2.4 Third-party integrations

| Service | Sends | Failure behaviour | Notes |
|---|---|---|---|
| Gmail SMTP | Alert text, screenshot | Queue and retry | About 500 messages a day; Google advises against app passwords (OD-6) |
| ipinfo.io | An HTTPS request (reveals the public IP) | Fields read "unavailable" | Rate limits unverified |
| GitHub | Source code only, never evidence | Local gates still run | |

### 2.5 Technology stack

| Layer | Choice | Why |
|---|---|---|
| Language | Python 3.11+ | Existing code and tests |
| Windows access | `ctypes` | No new dependency; already used for input time |
| Storage | `sqlite3` (WAL mode) | Standard library, transactional, no server |
| Rules and config | TOML via `tomllib` | Standard library |
| Secrets | DPAPI via `ctypes` | Tied to the Windows account |
| Hashing | `hashlib` SHA-256 | Standard library |
| Screenshot | `mss` | Existing |
| Tray | `pystray`, `Pillow` | Existing |
| HTTP out | `requests` | Existing |
| Review UI | `http.server` plus static HTML and JavaScript | No framework; see ADR-009 |
| Tests and gates | pytest and ruff in CI today; Bandit, gitleaks, pip-audit, ZAP planned | $0 |

## 3. Low-level design

**v1.1 first step:** before the v2.0 modules exist, v1.1 reorders capture in the current `Watcher` and moves sending to its own thread (FR-13), and adds the single-instance lock (added 2026-11-30, ADR-015), safe state and DPAPI credential.

### 3.1 Module boundaries

| Module | Responsibility | May depend on | Today |
|---|---|---|---|
| `spy/__main__.py` | CLI, startup, single instance | all | Exists; extend |
| `spy/instance.py` | One watcher per data folder | `config` | Exists |
| `spy/autostart.py` | Path of the logon shortcut, for `status` | none | Exists |
| `spy/sensors/` | Produce events; no decisions | `events`, `detector` | `input.py` exists; `detector*.py` moves here |
| `spy/events.py` | Event types, sensor contract, bounded queue and sensor start-up | none | Exists; not used by the agent yet |
| `spy/engine.py` | Rules, correlation, suppression, incident creation | `store`, `rules`, `capture` | Replaces `service.py` `Watcher` |
| `spy/rules.py` | Load and validate rules | none | Exists; not used by the agent yet. Matching is issue 19 |
| `spy/capture.py` | Screenshot, host and location details | `config` | Exists |
| `spy/chain.py` | Hash and verify (pure functions) | none | New |
| `spy/store.py` | All SQL, migrations, retention | `chain` | Replaces `state.py`, `outbox.py` |
| `spy/protect.py` | Encrypt and decrypt (interface plus DPAPI) | none | Exists; protects the v1 queue |
| `spy/vault.py` | The app password, encrypted on disk | `config`, `protect` | Exists |
| `spy/banner.py` | Monitoring notice after activity while armed | `state`, `detector` | Exists |
| `spy/delivery.py` | Queue, backoff, email cap | `store`, `notifier` | Exists, used by the v2 preview; no cap yet |
| `spy/notifier.py` | Build and send mail | `config` | Exists |
| `spy/health.py` | Heartbeat | `config` | Exists |
| `spy/logging_setup.py` | Logs, 30-day log expiry and crash hooks | `config` | Exists |
| `spy/tray.py` | Tray menu | `store` | Exists; extend |
| `spy/webui/` | Review API and page | `store` | New (v2.1) |

Rules: only `store` runs SQL; sensors never call the notifier; `chain` and `rules` do no input or output, so they test on any platform.

```python
class Sensor(Protocol):
    name: str
    def start(self, emit: Callable[[Event], None]) -> None: ...
    def stop(self) -> None: ...

@dataclass(frozen=True)
class Event:
    ts: float
    sensor: str                 # input | session | device | process | self
    type: str                   # e.g. session.unlock
    attrs: Mapping[str, str]    # untrusted text
```

Threads: tray (main), window messages (session and device), polling (input, process), engine, capture-and-seal, sender, and the review server when open. Sensors hand events to the engine through a queue bounded at 10,000. Each thread has its own SQLite connection with a busy timeout. One capture-and-seal thread keeps chain order equal to sequence order.

### 3.2 Data model

Location: `%APPDATA%\spy\spy.db`, evidence in `%APPDATA%\spy\evidence\`.

```mermaid
erDiagram
  EVENT ||--o{ INCIDENT_EVENT : "is part of"
  INCIDENT ||--|{ INCIDENT_EVENT : "is built from"
  INCIDENT ||--o{ EVIDENCE : has
  INCIDENT ||--o{ DELIVERY : "is sent by"
  EVENT {
    integer id PK
    real ts
    text sensor
    text type
    text attrs_json "DPAPI-encrypted"
  }
  INCIDENT {
    integer seq PK "AUTOINCREMENT"
    integer created_ts "epoch ms"
    text rule_id
    text severity
    text status
    text details_json
    text details_sha256
    text events_sha256
    text evidence_sha256 "null if no screenshot"
    text prev_hash
    text hash
    text verdict
    text note
  }
  INCIDENT_EVENT {
    integer incident_seq FK
    integer event_id FK
  }
  EVIDENCE {
    integer id PK
    integer incident_seq FK
    text kind
    text path
    text sha256
    real expires_ts
    real deleted_ts
  }
  DELIVERY {
    integer id PK
    integer incident_seq FK "nullable"
    text state
    integer attempts
    real next_attempt_ts
    real sent_ts
    text last_error
  }
  AGENT_STATE {
    integer id PK
    integer armed
    real armed_since
    integer revision
  }
  AUDIT {
    integer id PK
    real ts
    text action
    text source
    integer revision
    text detail
  }
  META {
    text key PK
    text value
  }
```

**Keys and chain head.** `INCIDENT.seq` is `INTEGER PRIMARY KEY AUTOINCREMENT`, so a number is never reused after a delete. On every seal, in the same transaction as the incident row, `META` is updated with `chain_head_seq` and `chain_head_hash`. The next incident takes its `prev_hash` from them, so the chain head survives the expiry of every incident row.

**Schema version.** `META` holds `schema_version` (`"1"` in v2.0). A database with an older version is migrated forward, one version at a time, inside a transaction; a failed step leaves the previous version intact. A database with a newer version is refused with a clear error and is not modified.

`AGENT_STATE` holds one row. `arm` and `disarm` update it and add the `AUDIT` row in one transaction; a revision with no audit row is treated as an outside change (FR-22). Code with the same rights can forge both, so this catches casual edits only.

**Incident lifecycle**

```mermaid
stateDiagram-v2
  [*] --> capturing
  capturing --> held: sealed
  capturing --> cancelled: disarm, sealed first
  held --> cancelled: disarm in delay
  held --> queued: delay over
  queued --> sent: accepted
  queued --> queued: retry with backoff
  queued --> expired: older than retention
  cancelled --> [*]
  sent --> [*]
  expired --> [*]
```

An incident found in `capturing` at startup is sealed with what exists and queued. An incident cancelled by a disarm while still in `capturing` is sealed first with what exists (`evidence_sha256` is null if no screenshot was taken), then marked `cancelled`, so every `seq` is chained and `verify` finds no gap. Tamper notices (FR-22) are incidents from the `self` sensor, so they are chained and delivered like any other. The daily summary (FR-23) is a delivery with no incident, so `DELIVERY.incident_seq` is nullable.

**What is recorded while disarmed.** `self` events (tamper, unclean stop, dropped events) are stored whether or not the agent is armed. Armed-only recording (FR-16) applies to the sensors that observe the user: `input`, `session`, `device` and `process`.

**Encryption of event data.** `EVENT.attrs_json` is encrypted at rest with DPAPI through `spy/protect.py`, the same protection as `INCIDENT.details_json`.

**Evidence chain.** `hash = SHA-256(canonical JSON of {v, seq, created_ts, rule_id, severity, details_sha256, evidence_sha256, events_sha256, prev_hash})`. Canonical form, format version `v = 1`: UTF-8 JSON with `sort_keys=True`, `separators=(",", ":")` and `ensure_ascii=False`; `created_ts` is an integer in epoch milliseconds, so no floating-point formatting is involved. A null digest is the JSON `null`. The digests cover plaintext. Erasing removes the screenshot and `details_json` but keeps the digests, so the chain still verifies. Status, verdict and note are not chained. Removing the newest records is only detectable against a hash already emailed (`verify --expect`).

**Migration.** On first v2.0 start: read `state.json` (armed is ignored, the agent starts disarmed), import `pending/` entries, rename the old files with a `.migrated` suffix.

### 3.3 Configuration and rules

```toml
# config.toml (additions)
[evidence]
retention_days = 7
record_retention_days = 30
max_mb = 500

[delivery]
max_per_24h = 100
notify_on_cancel = true        # OD-3

[sensors]
session = true
device = true
process = false

# rules.toml
[[rule]]
id = "input-while-armed"
severity = "high"
match = { type = "input.activity" }
suppress_seconds = 60

[[rule]]
id = "usb-after-unlock"
severity = "high"
sequence = [ { type = "session.unlock" }, { type = "device.arrival" } ]
within_seconds = 120

[[rule]]
id = "new-device"
severity = "medium"
match = { type = "device.arrival" }
allow = { device_id = ["USB\\VID_XXXX&PID_XXXX"] }
suppress_seconds = 300
```

The rule shape is inspired by Sigma and is not Sigma-compatible. Screenshots larger than 4 MB are scaled down so 100 unsent incidents stay within the 500 MB cap.

### 3.4 Command line

Existing: `run`, `arm`, `disarm`, `status`, `test-email`, and `erase --all` (added 2026-11-30 for the v1 queue: asks for `yes`, overwrites then deletes the queue folder and old temp screenshots, and reports counts; logs and mailbox copies stay). Added: `set-password [--from-config]` (v1.1, added 2026-11-30: reads without echo and only from a console; `--from-config` moves a plain-text line out of `config.toml` after `yes`); `verify [--expect SEQ HASH]`, `erase <seq>|--all`, `export <seq> <folder>` (v2.0); `ui` (v2.1).

### 3.5 Local review API (v2.1)

Base `http://127.0.0.1:{random port}/api/v1`. Started from the tray or `spy ui`, stopped after 15 idle minutes. The API has no arm or disarm endpoint.

**Request rules**
- `Authorization: Bearer <token>`; 256-bit, new each launch. The page receives it in the URL fragment, which is not sent to the server, then removes it from the address bar.
- `Host` must equal `127.0.0.1:{port}`.
- `POST` and `DELETE` need a matching `Origin` and `Content-Type: application/json`.
- No CORS headers. Responses carry `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'self'; img-src 'self' blob:`.
- No personal data in query strings. All event text is rendered with `textContent`.

| Method and path | Purpose | Success |
|---|---|---|
| `GET /status` | Armed, sensors, queue | 200 |
| `GET /incidents?limit=50&before={seq}` | Newest first, limit at most 200 | 200 |
| `GET /incidents/{seq}` | One incident with events | 200 |
| `GET /incidents/{seq}/screenshot` | Decrypted image | 200 `image/png`, 410 if erased |
| `POST /incidents/{seq}/triage` | Set verdict | 200 |
| `DELETE /incidents/{seq}/evidence` | Erase screenshot and details | 200 |
| `GET /events?type={type}&limit=100&before={id}` | Raw events | 200 |
| `GET /rules` | Loaded rules and load errors | 200 |
| `GET /verify` | Check the chain | 200 |

```json
// GET /status
{"armed": true, "armed_since": "2026-11-29T14:02:11+02:00",
 "sensors": [{"name": "device", "ok": true, "error": null}],
 "queued": 0, "last_send_ok": true, "autostart_installed": true}

// GET /incidents
{"items": [{"seq": 42, "created": "2026-11-29T14:05:03+02:00", "rule_id": "new-device",
            "severity": "medium", "status": "sent", "verdict": null, "has_screenshot": true}],
 "next_before": 41}

// GET /incidents/42
{"seq": 42, "created": "2026-11-29T14:05:03+02:00", "rule_id": "new-device",
 "severity": "medium", "status": "sent",
 "details": {"hostname": "LAPTOP", "public_ip": "203.0.113.7", "location": "City, Country"},
 "events": [{"id": 311, "ts": "2026-11-29T14:05:02+02:00", "type": "device.arrival",
             "attrs": {"device_id": "USB\\VID_XXXX&PID_XXXX"}}],
 "hash": "9f2c...", "prev_hash": "11ab...", "verdict": null, "note": null,
 "has_screenshot": true, "expires": "2026-12-06T14:05:03+02:00"}

// POST /incidents/42/triage   request
{"verdict": "owner", "note": "my own stick"}
// verdict is one of "real", "false_alarm", "owner"; note is at most 500 characters
// response
{"seq": 42, "verdict": "owner", "note": "my own stick"}

// DELETE /incidents/42/evidence
{"seq": 42, "erased": true}

// GET /events
{"items": [{"id": 311, "ts": "2026-11-29T14:05:02+02:00", "sensor": "device",
            "type": "device.arrival", "attrs": {"device_id": "USB\\VID_XXXX&PID_XXXX"}}],
 "next_before": 310}

// GET /rules
{"items": [{"id": "new-device", "severity": "medium"}], "errors": []}

// GET /verify
{"ok": false, "from_seq": 12, "to_seq": 42, "first_bad_seq": 30, "reason": "hash mismatch"}

// any error
{"error": {"code": "unauthorized", "message": "missing or invalid token"}}
```

Errors: 400 `bad_request`, 401 `unauthorized`, 403 `forbidden_origin`, 404 `not_found`, 405 `method_not_allowed`, 410 `erased`, 413 `too_large` (body over 4 KB), 500 `internal` (no traceback in the response).

### 3.6 Error handling

The v1 pattern stays: a failure is logged once per failing streak, work already on disk is retried, and nothing optional stops detection.

| Failure | Behaviour |
|---|---|
| A watcher is already running, or the lock file cannot be used | `run` logs and prints why, exits with code 1 and changes no state (ADR-015) |
| Sensor cannot start or crashes | Others continue; shown in `status`; retried with backoff |
| Rule file invalid | Keep the last valid set; at first start use built-in input and unlock rules |
| Event queue full | Count drops, record a `self.dropped` event |
| Screenshot fails (including locked screen) | Incident continues as text only |
| IP lookup fails, or takes longer than 6 s in all | "unavailable" |
| spy stops before an alert's lookup ends | The alert is sent at the next start with location "unavailable"; a later lookup could report a different place |
| Encryption fails | Keep the incident, do not write plaintext, log an error |
| Stored app password cannot be decrypted | `run` logs an error naming `set-password` and exits; it does not fall back to `config.toml` |
| App password only in `config.toml` | v1.1: used, with a warning at start and in `status`. v2.0: no longer read |
| Send fails | Backoff 30 s doubling to 600 s (existing) |
| Authentication rejected | Same retry, plus a tray warning |
| Database locked | Busy timeout, then retry the step |
| Database has a newer schema version | Refuse to open, leave it untouched, print a clear error and exit 1 |
| Schema migration fails | Roll back the step; the previous version stays intact; report the error |
| Database corrupt | Move aside, start a new chain, send a tamper notice, start disarmed |
| State unreadable while running | Keep the last known state, do not write over the file, log one error marked `tamper` (FR-12); `status` and the tray tooltip report it |
| State unreadable at start, or on `arm`/`disarm` | Copy it to `state.json.bad` and write a new one; `run` starts disarmed, in memory if it cannot write |
| State cannot be written | `arm`/`disarm` print an error and exit 1; the tray logs it |
| Disk full | Evict sent evidence; if still full, send text only |
| Uncaught exception | Existing crash hooks log it |

### 3.7 UI wireframes

Tray menu:
```text
+--------------------------------+
| spy: ARMED since 14:02         |
| ! Last send failed             |
|--------------------------------|
| Disarm                         |
| Review incidents...            |
| Verify evidence                |
|--------------------------------|
| Quit                           |
+--------------------------------+
```

Incident list:
```text
+----------------------------------------------------------------------+
| spy review      ARMED   Sensors 3/3   Queued 0   Chain: OK  [Verify] |
|----------------------------------------------------------------------|
| Filter: [All severities v] [All verdicts v]                          |
| #    Time              Rule                 Sev    Status   Verdict  |
| 42   11-29 14:05:03    new-device           MED    sent     -        |
| 41   11-29 14:04:40    input-while-armed    HIGH   sent     real     |
| 40   11-28 09:12:07    input-while-armed    HIGH   cancel   owner    |
|                                                       [Older >]      |
+----------------------------------------------------------------------+
```

Incident detail and triage:
```text
+----------------------------------------------------------------------+
| < Back     Incident 42  new-device  MEDIUM  sent                     |
|----------------------------------------------------------------------|
| +---------------------------+  Time      2026-11-29 14:05:03         |
| |                           |  Host      LAPTOP                      |
| |        screenshot         |  IP        203.0.113.7                 |
| |                           |  Location  City, Country (approx.)     |
| +---------------------------+  Deleted on 2026-12-06                 |
| Events                                                               |
|   14:05:02  device.arrival   USB\VID_XXXX&PID_XXXX                   |
| Hash 9f2c...   previous 11ab...                                      |
|----------------------------------------------------------------------|
| Verdict: ( ) Real  ( ) False alarm  (x) It was me                    |
| Note: [______________________________]   [Save]    [Erase evidence]  |
+----------------------------------------------------------------------+
```

Erase asks for confirmation and says the mailbox copy is not removed. Controls are reachable by keyboard and severity is shown as text, not colour alone.

## 4. Threat model

### 4.1 Assets and actors

Assets: screenshots and details, incident chain, email credential, armed state, rules, and the alert path itself.

| Actor | Capability | Defended? |
|---|---|---|
| A1 Passer-by at the unlocked laptop | Mouse and keyboard | Yes, main target |
| A2 Insider who knows spy | Same, plus knows the commands | Partly |
| A3 Other code running as the user | Reads and writes all user files | Barely; detection only |
| A4 Network attacker | Observe or block traffic | Yes |
| A5 Web page in the owner's browser | Sends requests to loopback | Yes |
| A6 Administrator or physical disk access | Everything | No (disk encryption such as BitLocker is assumed [U]) |

### 4.2 Trust boundaries

```mermaid
flowchart LR
  subgraph TB1["Boundary 1: Windows session"]
    P["Person at keyboard"]
    Proc["Other user processes"]
    Br["Browser pages"]
  end
  subgraph TB2["Boundary 2: spy process"]
    Core["Engine, sender, review API"]
  end
  subgraph TB3["Boundary 3: files in the user profile"]
    F[("Config, database, evidence, rules, logs")]
  end
  subgraph TB4["Boundary 4: internet"]
    G["Gmail and mailbox"]
    I["ipinfo.io"]
  end
  P --> Core
  Br -->|loopback HTTP| Core
  Proc --> F
  Core <--> F
  Core --> G
  Core --> I
```

Boundary 3 is weak by design: files are protected only by the Windows account. Boundary 2 is also weak, because same-user code can end the process.

### 4.3 STRIDE

S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege.

| ID | STRIDE | Threat | Mitigation | Requirements | Risk | Residual |
|---|---|---|---|---|---|---|
| T-01 | T, D | Intruder disarms or quits | Screenshot first; cancel and disarm notices; disarm secret is OD-4 | FR-13, FR-22 | R-01 | High until OD-4 |
| T-02 | D | Intruder kills the process | Early send; unclean-stop notice at next start | FR-22, NFR-08 | R-01 | High: silence until restart |
| T-03 | I | Screenshots read from disk | DPAPI encryption, retention, disk encryption | FR-24, FR-29, NFR-10 | R-03 | Same-user code can decrypt |
| T-04 | T, R | Records edited or deleted | Hash chain, emailed hashes, `verify` | FR-21 | R-03 | Detection, not prevention |
| T-05 | S, I | App password stolen and used to send as the owner | DPAPI; dedicated sender account; revoke | FR-14, NFR-11 | R-04 | Same-user code can decrypt |
| T-06 | S, I | Server faked on a hostile network | `starttls` gets `ssl.create_default_context()` (fixed 2026-11-29 [V]); HTTPS lookup verifies by default [I] | NFR-19 | R-18 | Low |
| T-07 | D | Network blocked or removed | Persistent queue and retry | FR-08, NFR-09 | R-16 | Theft with no reconnection |
| T-08 | T | State file edited, or race between processes | Transactional state, audit revision, single instance, no silent disarm | FR-11, FR-12, FR-22 | R-15 | Forged audit rows |
| T-09 | D | Flood to evict evidence or exhaust mail quota | Suppression, 100 per day cap, protected first incidents, disk cap | FR-20, FR-23, NFR-07, NFR-09 | R-11 | Later incidents may be dropped |
| T-10 | E, T | Malicious dependency | In place: hashed lock file, pip-audit in CI, minimal set. Dependabot alerts and security updates enabled 2026-12-01. Planned: dev tool hashes | NFR-16, C-07 | R-13 | Zero-day packages |
| T-11 | S, I, E | Web page or local program calls the review API, DNS rebinding, CSRF, or script injection through a device or process name | Loopback, off by default, token, Host and Origin checks, no CORS, CSP, `textContent` | NFR-12 | R-14 | Same-user code can read the process |
| T-12 | I | Other people's data kept or exposed | Armed-only recording, retention, erase, notice | NFR-10, NFR-15, FR-24 | R-02 | Mailbox copies are manual |
| T-13 | D | Alert path fails unnoticed (credential revoked, autostart missing, sensor dead) | `status`, tray warning, live tests, monthly test email | FR-09, FR-15 | R-05, R-09 | Depends on the owner looking |
| T-14 | I | Secrets or personal data in logs | Redaction; no IP or screenshots logged | FR-10, NFR-11 | R-04 | Tracebacks may hold user paths |
| T-15 | T | Allowlist edited to hide a device | Record rule-file hash at load; notice on change while armed | FR-20, FR-22 | R-01 | Change made before arming |
| T-16 | I, R | Mailbox compromised: evidence read or witness deleted | Mailbox 2-Step Verification; delete old alerts | FR-21 | R-03 | Outside the software |

T-06 was a defect in v1. It was fixed on 2026-11-29: an untrusted server is rejected before login, and the Gmail handshake verifies [V].

### 4.4 Privacy threats (LINDDUN)

Category names are from general knowledge; the LINDDUN site was unreachable **[U]**.

| Category | Threat here | Mitigation |
|---|---|---|
| Linking | Incidents show when a particular person used the laptop | 30-day record retention |
| Identifying | A screenshot can name the person or others on screen | 7-day retention, encryption, erase |
| Non-repudiation | A person cannot deny presence | Use only to protect the device; do not share |
| Detecting | Metadata reveals the owner's routine | Armed-only recording |
| Data disclosure | Screen content includes private messages or credentials | Encrypt, TLS, short retention, own devices only |
| Unawareness | The person does not know they are recorded | Visible notice on the device: a banner from the first detected activity until disarm, and a tray tooltip while armed (ADR-014, amended 2026-12-05) |
| Non-compliance | GDPR duties apply if the household exemption does not | Records in [SRS section 5](requirements-srs.md#5-compliance-control-mapping); erase on request |

## 5. Architecture decision records

All are **Accepted** by the sign-off in section 6. Date 2026-11-29.

| ADR | Context | Decision | Consequences |
|---|---|---|---|
| 001 Process model | One user, one device | Modular monolith in the user session | Simple; can be killed by the same user |
| 002 Privilege | No admin setup wanted; Security log is denied [V] | Normal rights only | No failed-logon or driver telemetry |
| 003 Storage | JSON state has a race; queue needs history | SQLite replaces `state.json` and the JSON outbox | Transactions and queries; one migration to write |
| 004 Capture order | The IP lookup delays the screenshot in v1 | Screenshot first, enrich and seal after | An extra lifecycle state. In v1 (built 2026-11-30) a watcher thread stores and cancels, one sender thread looks up and sends, and the "waiting" states are held in memory only. A stalled send delays the next alert's lookup and mail, not its screenshot |
| 005 Rules | Need tunable detection without a new dependency | TOML rules, Sigma-inspired | Existing Sigma rules cannot be imported |
| 006 Evidence integrity | No server to hold a trusted copy | SHA-256 chain, hash emailed with each alert | Alteration is evident, not blocked |
| 007 Sensors | Keyboard hooks invite antivirus flags [U] | Windows notifications and input time; `pynput` installed only off Windows | No key content, by design; needs spikes S1, S2 |
| 008 Secrets | Password is in plain text | DPAPI for credential and evidence | Tied to one account; backups are not portable. v1.1 keeps the plain-text fallback, with a warning, so that an upgrade does not stop spy at logon; remove it in v2.0 |
| 009 Review UI | The owner wants to browse incidents | Loopback API and static page, on demand | Adds the only listening socket; `http.server` is not hardened for exposure. Fall back to a Tkinter window if NFR-12 checks cannot be met |
| 010 LLM triage | Untrusted text, no demonstrated value | Not included | Manual triage |
| 011 Retention | Minimise personal data | 7 days evidence, 30 days records | Old matters need `export` first (OD-2) |
| 012 Delivery gates | No server-side enforcement at $0 | Direct to main with CI; pre-push gates planned, none installed (2026-12-01) | Gates can be skipped; accepted in OD-1 |
| 013 Distribution | Unsigned binaries are often flagged [U] | Run from source; no packaged build | Python required on each laptop |
| 014 Monitoring notice | The design asked for a visible notice without saying what it is. Chosen by the owner on 2026-11-30, after the section 6 sign-off | An always-on-top banner on the primary monitor while armed, and a tray tooltip | An intruder sees it and may disarm (OD-4); it appears in screenshots; it covers a strip at the top of the screen; not shown on other monitors or the lock screen. **Amended 2026-12-05 by the owner:** the banner is larger and appears at the first activity after the arming delay, then stays until disarm, so the first capture happens before the notice is visible |
| 015 Single instance | Two watchers disarm each other and lose queued alerts. Added on 2026-11-30 at the owner's request, after the section 6 sign-off; the mechanism was the implementer's choice | `spy run` holds an operating system lock on one byte of `spy.lock` in the data folder for as long as it runs | Freed by the system when the process ends; per data folder, not per logon session; an older watcher does not take it; no protection against deliberate interference |
| 016 Preview engine flag | v2 needs several sprints before it can replace v1, and `main` must stay releasable. Accepted 2026-12-02, after the section 6 sign-off | `spy run --engine v2` starts the v2 engine; without the flag v1 runs unchanged. Until the cutover in sprint S7, `state.json` remains the authority for the armed state | v1 fixes can still ship as `v1.1.x`; two engines exist for a time; the v2 database is not the armed-state authority yet, so v2 must read `state.json` |

## 6. Exit gate: architecture and security review before coding

**Architecture**
- [x] ADR-001 to ADR-013 accepted or revised
- [ ] Spikes S1 to S4 recorded with results
- [x] Every Must requirement maps to a module in section 3.1
- [ ] NFR targets are reachable by this design, or changed
- [x] Migration from v1 files described and testable

**Security**
- [x] Threat model reviewed; residual risks T-01 and T-02 accepted in writing (NaviAndrei, 2026-11-29)
- [x] T-06 fixed and covered by a test
- [x] API request rules have negative tests planned
- [ ] Secrets never reach logs, repository or CI
- [x] Personal-data flows match section 4.4 (ticked 2026-11-30, after the sign-off below, on the owner's instruction; limits in 6.1)

**Sign-off**

| Role | Name | Date |
|---|---|---|
| Software Architect | NaviAndrei | 2026-11-29 |
| Tech Lead | NaviAndrei | 2026-11-29 |
| Security Engineer | NaviAndrei | 2026-11-29 |
| UI/UX Designer | NaviAndrei | 2026-11-29 |
| Product Owner | NaviAndrei | 2026-11-29 |

One person holds these roles, so sign no sooner than 24 hours after finishing the review (R-06). **That wait was not observed:** the document was signed the day it was written. Entered on the owner's instruction.

**Open at signing:** spike results, NFR targets being reachable (spike S4 not run), secrets staying out of logs, repository and CI, and personal-data flows matching section 4.4.

### 6.1 Check of the four open items, 2026-11-29

Three stay unticked. Personal-data flows was ticked on 2026-11-30.

| Item | Done | Why it stays open |
|---|---|---|
| Spikes S1 to S4 | S3 passed on 2026-11-30 and S4 on 2026-11-29; S1 and S2 run in part ([results](feasibility.md#21-results-2026-11-29-and-2026-11-30)) | The S1 and S2 counts need the owner |
| NFR targets | See below | NFR-01 not verified end to end; NFR-02 to NFR-04 cannot be measured before v2.0 exists; NFR-05 and NFR-06 not measured on the full app while armed |
| Secrets | Two latent leaks fixed with tests (the config object printed the app password; non-text log fields skipped address masking). `tests/test_no_secrets.py` scans committable files. `.github/workflows/ci.yml`, added 2026-11-29, runs it with the other tests and ruff on GitHub on every push and pull request to `main`. A pattern scan of git history found only the placeholder and the test dummy | The workflow passed on GitHub on 2026-11-29 (commit `9af58d6`) [V]; the item has not been reassessed since. Nothing runs the tests locally on commit or push. CI runs after a push, so it can report a committed secret but not stop it (no required checks on `main`; a ruleset since 2026-12-01 only blocks force pushes and deletion, [charter](project-charter.md#75-devsecops)). The scans match patterns and CI scans the checked-out files, not history; the real password was not compared |
| Personal-data flows | Traced with the real code on 2026-11-29. Encryption, expiry, erase and notice added and tested on 2026-11-30 (below) | Closed on 2026-11-30; limits below |

**Performance targets**

| NFR | Target | Measured | Result |
|---|---|---|---|
| NFR-01 | Screenshot within 1.0 s of input, p95 | Capture p95 198 ms plus up to 200 ms polling is about 0.4 s for the screenshot-first order [I]. v1 does the IP lookup first: five live runs took 0.285 to 1.088 s from detection to stored, the two fastest while offline | Reachable by the design [I]; v1 had one sample over; the 50 end-to-end trials were not run. FR-13 (2026-11-30) now stores the screenshot before the lookup. One live run with it on 2026-11-30 took 0.27 s from detection to stored [V]; the 50 trials from the input are still not run |
| NFR-02 to NFR-04 | Detection, delivery, throughput | Nothing | Not measurable yet |
| NFR-05, NFR-06 (v2.0 targets) | Under 1% of a core; under 150 MB | 600 s of the v1 poll loop, armed and idle, without the tray (`python -m spikes.perf_idle --seconds 600`): 0.445% of one logical core, working set 34.3 MB. The full running app over the same time, **disarmed**: 0.82% (4.97 CPU s in 606 s), working set 43.3 MB before and 32.3 MB after, 140.1 MB peak since it started | Under both limits in what was measured. The full app while armed was not measured then. On 2026-11-30, with the banner up, armed for 60 s inside a very long arming delay: 0.651% of one core, 55.0 MB. No capture happened in that window, and 60 s is shorter than the 10 min the target names |
| NFR-07 to NFR-10 | Disk, availability, offline, retention | Not measured | v2.0 |

**Personal data in v1, as of 2026-11-30**

| Flow | What the code does | Against section 4.4 |
|---|---|---|
| Screenshot | Captured into memory, encrypted with DPAPI, stored as `pending/<id>.shot`; decrypted in memory only to send; deleted after send or cancel, or if storing fails. No plaintext file is written | Matches [V] |
| Time, host name, public IP, location | Encrypted with DPAPI inside `pending/<id>.json`. The alert ID, creation time, next attempt and attempt count stay readable | Matches for the details [V]; the times stay readable |
| Encryption fails | The alert is held in memory, nothing is written as plaintext, a restart loses it | Matches section 3.6 (tested with a forced failure) |
| Unreadable data | A damaged screenshot is deleted and the text still sends. Details that cannot be decrypted are set aside as `.bad` without the screenshot | Matches |
| Plaintext entries from earlier versions | Encrypted the first time the queue is read | Matches (tested with planted files) |
| Retention | Screenshots deleted after 7 days; queued and `.bad` entries after 30; leftover screenshot and partial files after 7. Checked at start and every 60 s | Matches while spy runs; nothing expires while it is stopped |
| Erase | `erase --all` removes the queue folder and old temp screenshots. The zero overwrite is best effort: an SSD or backup can keep old copies | Matches for local data; no per-incident erase (v2.0) |
| Notice | Banner on the primary monitor from the first activity until disarm; tray tooltip while armed | Matches (ADR-014 as amended 2026-12-05). The earlier banner was seen on screen on 2026-11-30 [V]. The amended one is covered by tests, and the owner confirmed on screen on 2026-12-05 that it behaves as intended |
| IP lookup | HTTPS request to ipinfo.io, made by the sender thread after the screenshot is stored (since FR-13, 2026-11-30) | Matches section 2.4 |
| Email | Verified TLS; host name in the subject; time, host name, IP and location in the body; one PNG | Matches; mailbox copies stay until deleted by hand |
| Logs | No IP, location or address appeared in the traced run. The start line holds the config path, which contains the Windows user name. Rotated by size; lines older than 30 days are dropped at start and every 60 s | Matches the 30-day limit while spy runs. A mail server error that quotes the IP would be logged [I] |
| `state.json`, `health.json` | Armed flag, last alert time, disarm count; process ID, heartbeat, last send result, what the watcher holds and any state read error (since FR-12; the error can include the file path) | No personal content beyond timing |

**Why "Personal-data flows match section 4.4" is ticked**
- Each section 4.4 mitigation is in place for v1 within the limits below: retention of 30 and 7 days, encryption, erase, TLS, armed-only recording and the banner. "Use only on your own devices, do not share" is a rule in the README, not something code enforces.
- Real armed run, one watcher, 2026-11-30: the alert was stored encrypted at 14:06:25, the mail server accepted it at 14:06:36 on the first attempt, and the queue was then empty [V]. The owner confirmed the same day that the email arrived with its screenshot.
- DPAPI data stays readable across a restart of Windows (spike S3, run by hand, not from a startup entry).
- CI ran these changes on GitHub on 2026-11-30 (commit `168f2fe`): ruff reported nothing and 111 tests passed [V]. This does not repeat the armed run or the checks on screen.

**Limits that remain**
- Queued entries and logs expire only while spy runs.
- Mailbox copies are deleted by hand ([SRS section 5](requirements-srs.md#5-compliance-control-mapping); the procedure is in the README). `erase --all` leaves them and the logs, and there is no per-incident erase.
- The zero overwrite on erase is best effort: an SSD or a backup can keep old copies.
- Alert times and attempt counts in the queue stay readable.
- The banner covers the primary monitor only, not the lock screen, appears only after activity (so normally not in the first screenshot), and anyone who sees it can disarm.
- A mail server error that quotes the IP would be logged [I].
- A watcher started before these changes keeps writing plaintext until it is stopped, and does not take the single-instance lock (ADR-015), so a new one can start beside it. On 2026-11-30, before the lock, two watchers set four captured alerts aside as `.bad` and none was sent [V].
