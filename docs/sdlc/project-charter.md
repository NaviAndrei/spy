# spy HIDS: Project Charter

| Field | Value |
|---|---|
| Status | Signed off 2026-11-29 |
| Date | 2026-11-29 |
| Phase | 1, Planning (Product Manager, Software Architect, Security Architect views) |

Related: [Scope](project-scope.md) · [Budget](budget.md) · [Feasibility](feasibility.md) · [Risks](high-level-risks.md) · [Requirements](requirements-srs.md) · [Design](system-design-sdd.md)

**Evidence labels used across this suite:** **[V]** verified on 2026-11-29 (code, a command run on the target laptop, or a primary page). **[I]** inferred from verified facts. **[U]** unverified.

## 1. Purpose

`spy` v1 watches for keyboard and mouse input while armed and emails a screenshot. This project grows it into a small host-based intrusion detection system (HIDS) for the owner's own Windows laptops: more signal sources, a local event store with rules, evidence that shows if it was altered, and later a local review screen.

## 2. Goals and success measures

| ID | Goal | Measure |
|---|---|---|
| G1 | Trust v1 before extending it | A live armed test, including offline retry, passes and is recorded |
| G2 | Detect more than input | Session lock/unlock and device arrival raise incidents on the target laptop |
| G3 | Make tampering visible | `spy verify` reports any altered incident within retention, and any removed one when checked against the last emailed hash |
| G4 | Keep noise low | Under 1 owner-caused false alert per week over a 4-week trial |
| G5 | Be audit-ready, not certified | Every control in [SRS section 5](requirements-srs.md#5-compliance-control-mapping) has a named piece of evidence |
| G6 | Cost nothing in cash | See [budget](budget.md) |

## 3. Differentiators

Produced with structured ideation. These are hypotheses to test, not proven advantages.

| ID | Idea | Borrowed mechanism | Limit |
|---|---|---|---|
| D1 | Hash-chained evidence; each alert email carries the chain hash, so the inbox is a free witness off the device | Publishing a notary digest | Shows alteration, does not prevent it. An intruder with mailbox access can delete the witness |
| D2 | Two-signal correlation: some rules need two related events before alerting | Immune co-stimulation | Can miss a single-signal intrusion, so input detection stays single-signal |
| D3 | Silence is a signal: a cancelled alert, a disarm after an incident, or an unclean stop produces a notice | Tamper-evident seal | A killed process is only reported at its next start |

**Lead idea: D1.** Falsification test (under 48 h): chain 10 incidents, edit one record and delete another, and check that verification against the emailed hashes finds both.

Rejected for now: local LLM triage (no supporting source found [U], adds prompt-injection exposure, little to triage on one host), canary files (detecting reads is believed to need audit rights [U]), cloud dead-man's switch (adds a backend, which constraint C-02 forbids).

Judgment scores for D1, not measurements: novelty 5, contradiction resolution 6, feasibility 9, upside 6 (of 10).

## 4. Stakeholders

| Role | Who | Responsibility |
|---|---|---|
| Sponsor, Product Owner | Repository owner | Priorities, sign-offs, accepting risk |
| Developer, Tech Lead, Architect, BA, QA, AppSec | Repository owner | Build, test, review |
| End user | Repository owner | Arms, disarms, reviews alerts |
| Affected person | Anyone captured at the keyboard | Not a participant; interests covered by privacy requirements |

One person holds every role except the last. Sign-off tables therefore record a deliberate second pass, not independent review (risk [R-06](high-level-risks.md)).

## 5. Milestones and release plan

Dates assume about 6 hours a week [U]. Effort is in [budget](budget.md#3-engineering-effort).

| Milestone | Content | Target |
|---|---|---|
| M0 Documents signed | This suite, open decisions closed | 2026-12-13 |
| M1 v1.1 Hardening | FR-11 to FR-15, CI gates, dependency lock, live test | 2027-01-31 |
| M2 v2.0 Multi-source HIDS | FR-16 to FR-25, FR-29 | 2027-06-27 |
| M3 v2.1 Local review UI | FR-26 to FR-28 | 2027-08-29 |

## 6. Exit gates

**Gate P1 (end of planning)**
- [x] [Feasibility](feasibility.md) decision accepted
- [x] [Scope](project-scope.md) and [budget](budget.md) accepted
- [x] Every High risk has a mitigation or an explicit acceptance
- [x] Open decisions in section 8 answered
- [x] Sponsor sign-off: name NaviAndrei date 2026-11-29

Signing also accepts the [residual risks](high-level-risks.md#3-residual-risks-to-accept-need-sponsor-sign-off). Entered on the owner's instruction.

**Gate per release**
- [ ] All Must requirements of the release pass their acceptance checks
- [ ] CI green on the commit to be tagged
- [ ] No open High finding from SAST, secret or dependency scans
- [ ] Live smoke test recorded on the target laptop
- [ ] Release tagged and `CHANGELOG.md` updated

## 7. Engineering governance

### 7.1 Definition of Ready
A ticket enters a sprint only when all are true:
- [ ] States what, why, in scope, not in scope
- [ ] Links a requirement ID
- [ ] Has Given/When/Then acceptance criteria
- [ ] QA pass done: negative and edge cases listed
- [ ] Security impact noted; threat model updated if a trust boundary changes
- [ ] Personal-data impact noted
- [ ] Dependencies and unknowns resolved, or a time-boxed spike exists
- [ ] Small enough for one change of about 400 lines or fewer

### 7.2 Change and review rules
- One logical change per change set, about 400 changed lines at most.
- Review within 24 hours of the change being ready.
- Self-review checklist plus an automated (AI or scanner) second pass.
- Conventional commits; releases tagged from a green commit.
- Work goes directly to `main`, without pull requests (OD-1).

### 7.3 Architecture Decision Records
Any choice that is costly to reverse (storage, process model, privilege level, external service, new runtime dependency, data retention) gets an ADR before code. ADRs live in [SDD section 5](system-design-sdd.md#5-architecture-decision-records) until there are more than about 15, then move to `docs/adr/`.

### 7.4 Shift-left QA
- The QA pass happens at requirements review: no requirement without an acceptance check.
- Every defect gets a failing test before the fix.
- The regression suite runs in CI on every push.

### 7.5 DevSecOps

| Practice | How it applies here |
|---|---|
| Infrastructure as code | No cloud exists. Versioned CI workflows, packaging and install scripts. Hashed lock file `requirements.lock` for Windows and Linux, installed with `--require-hashes`; `requirements.txt` is its input. Dev tools are pinned by version only (2026-12-01) |
| Containers | Planned: Linux container for platform-independent tests only. Not in place (2026-12-01). The agent needs the interactive Windows desktop and cannot run in one |
| CI gates | In `.github/workflows/ci.yml`: ruff and pytest on Windows; pytest on Linux (a `linux` job, blocking since its first green run on 2026-12-01); Bandit, gitleaks and pip-audit on Ubuntu (2026-12-01) |
| SAST, secrets, supply chain | In CI since 2026-12-01: Bandit (fails on medium and high findings), gitleaks (whole history), pip-audit (lock file). Enabled on GitHub on 2026-12-01 and read back: secret scanning, push protection, Dependabot alerts and security updates, private vulnerability reporting (OD-7). The secret check test `tests/test_no_secrets.py` also runs |
| DAST | ZAP baseline against the local API, from v2.1 only |
| Where the gates run | On every push (OD-1) |
| Threat modeling | Done at design, [SDD section 4](system-design-sdd.md#4-threat-model); revisited when a boundary changes |
| Definition of Done | [Section 7.6](#76-definition-of-done) |

The repository has been public since before 2026-12-01, so GitHub Free's code security features are available at no cost (OD-7). A branch ruleset on `main`, active since 2026-12-01, blocks force pushes and deletion of the branch (OD-1). It does not require pull requests or passing checks, so the gates still cannot block a push on the server. Enforcement is planned as a local pre-push hook plus the release gate in section 6. No pre-push hook is installed yet (2026-12-01), so today the gates are CI after a push and the release gate.

### 7.6 Definition of Done
A story or task is done only when all are true. The checks run from the repository folder; the commands are in the [release runbook](../runbooks/release.md#4-local-checks).
- [ ] Each acceptance criterion is shown by a test or by a recorded device check
- [ ] Negative cases from the Definition of Ready are covered
- [ ] One logical change of about 400 changed lines or fewer, in a conventional commit that references the issue
- [ ] The Windows, Linux and security CI jobs are green on that commit
- [ ] At least 80% line coverage for `spy/store.py`, `spy/chain.py` and `spy/rules.py` once they exist (NFR-16, from v2.0). Measured locally with `pytest --cov=spy --cov-report=term-missing` until coverage runs in CI
- [ ] `CHANGELOG.md` under `[Unreleased]`, the SRS traceability table and the test plan are updated
- [ ] No secret or personal data in code, fixtures or logs
- [ ] Self-review done within 24 hours of the change being ready (section 7.2)

This is the per-change bar. A release also has to pass the [gate per release](#6-exit-gates), and a milestone adds its own exit criteria in the tracking issue.

## 8. Sponsor decisions

The sponsor accepted every recommendation on 2026-11-29. A decision can be reopened until the M0 sign-off.

| ID | Question | Options | Decision (2026-11-29) |
|---|---|---|---|
| OD-1 | The PR review rule conflicts with the owner's standing "work on main, no branches" rule | (a) keep direct-to-main with pre-push gates, CI and a 24 h self-review; (b) allow short-lived branches and PRs for this repository | **(a)**. It keeps the standing rule, and gives weaker change-management evidence [I]. **Addition, 2026-12-01:** a branch ruleset on `main` blocks force pushes and branch deletion only; direct pushes stay allowed, and pull requests and required checks stay off |
| OD-2 | Evidence retention on the device | 3, 7 or 30 days | **7 days** (3 days would also have shortened the offline window in NFR-09) |
| OD-3 | Notice when an alert is cancelled by disarm (changes v1 behaviour) | On or off by default | **On**, text only, no screenshot |
| OD-4 | Require a secret to disarm | None, passphrase, Windows credential prompt | **Deferred** until after the v2.0 trial |
| OD-5 | Failed-logon detection needs Security log rights [V] | Leave out, or add the account to Event Log Readers (needs admin; whether that is sufficient is [U]) | **Leave out** of v2.0 |
| OD-6 | Email credential | Keep the Gmail app password, or move to OAuth | **Keep** the app password, behind a replaceable notifier |
| OD-7 | Paid scanning is unavailable on a private repository (the repository was private when this was decided) | Stay private with free scanners, or make public (needs a licence and a history review) | **Stay private** until 2026-12-01. **Changed by the sponsor on 2026-12-01: public**, for portfolio visibility. The MIT `LICENSE` was added (commit `99a635d`). History review: the author email in git history is also public on the owner's GitHub profile, so history is left unchanged. Secret scanning, push protection, Dependabot alerts and security updates, and private vulnerability reporting were then enabled and read back |
| OD-8 | A personal email address appears as the example recipient in `README.md` and `config.example.toml` [V] | Replace with a placeholder, or leave | **Replaced** in both files. Removed from the tests on 2026-11-29; git history still contains it |
