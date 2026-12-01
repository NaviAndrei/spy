# spy HIDS: Budget

Ceiling: **$0 cash per month.** Related: [Charter](project-charter.md) · [Risks](high-level-risks.md) · [Feasibility](feasibility.md)

Evidence labels are defined in the [charter](project-charter.md).

## 1. Cash cost (infrastructure, tooling, licensing)

| Item | Plan | Cost | Limit that matters | Label |
|---|---|---|---|---|
| Repository | GitHub Free, public since 2026-12-01 (OD-7) | $0 | A ruleset blocks force pushes and deletion on `main`; no required checks | [V] |
| CI compute | Included in GitHub Free | $0 | $12 of compute a month; Linux 2-core $0.006/min, Windows 2-core $0.010/min | [V] |
| CI artifacts | Included | $0 | 500 MB | [V] |
| Dependency alerts | Dependabot alerts and security updates, enabled 2026-12-01 | $0 | Available for user-owned repositories | [V] |
| SAST, secrets, dependency audit | Bandit, gitleaks and pip-audit in CI since 2026-12-01 (Ubuntu job) | $0 | Open-source licences; gitleaks needs no key for a personal account [V] | [U] licences checked by a research agent only |
| DAST | Planned: ZAP baseline in a container (v2.1) | $0 | Passive scan only | [U] |
| Secret scanning, push protection | Enabled 2026-12-01 | $0 | Free on public repositories; paid on private ones | [V] |
| CodeQL | Not used | $0 | Free on public repositories; paid on private ones | [V] availability; price [U] |
| Alert email | Personal Gmail | $0 | About 500 messages a day | [V] |
| IP location | ipinfo.io without a token | $0 | Rate limit | [U] |
| Runtime and libraries | Python and packages | $0 | Licences not reviewed | [U] |
| Hosting, database | None; SQLite on the device | $0 | | [I] |
| Code signing | Not bought | $0 | Azure Artifact Signing needs a paid subscription and, for individuals, US or Canada residence | [U] checked by a research agent only |
| AI-assisted review | Only tooling the owner already has | $0 extra | If none, rely on checklist and scanners | [U] |

## 2. CI budget check

Assumed job times: Windows check 5 min, Linux test 3 min, Ubuntu security 1 min [U]. The security job's share is a guess from one observed run of about 45 s.

| Scheme | Cost per push | Pushes a month within $12 |
|---|---|---|
| Windows check, Linux test and Ubuntu security on every push (in place since 2026-12-01) | 5×0.010 + 3×0.006 + 1×0.006 = $0.074 | about 162 |
| Linux on every push, Windows on tags only | $0.018 | about 660 |

The first scheme fits. Switch to the second if monthly use passes $8.

## 3. Engineering effort

All estimates are [U] and should be revised after v1.1.

| Milestone | Hours | Main items |
|---|---|---|
| M0 | 6 | Review and sign these documents |
| M1 v1.1 | 25 to 35 | Spikes S3 and S4 (4), hardening, CI, live test |
| M2 v2.0 | 90 to 130 | Spikes S1 and S2 (8), store and migration, sensors, rules, chain, retention |
| M3 v2.1 | 35 to 50 | API, page, security tests |
| **Total to v2.1** | **156 to 221** | At 6 h a week: 26 to 37 weeks |
| Upkeep after release | 2 to 4 a month | Dependency updates, retention checks, live test |

The M3 target is 39 weeks after 2026-11-29. The upper estimate leaves about two weeks of slack, so M3 is the first thing to slip (risk R-12).

## 4. What would break the ceiling

| Trigger | Likely cost | Response |
|---|---|---|
| Distributing a packaged binary that antivirus flags | Signing fees | Keep running from source |
| Making the repository private again, then wanting CodeQL or secret scanning | Per-committer licence | Go without, or stay public (OD-7) |
| Wanting an off-device watcher that notices silence | A hosted service | Deferred |
| GitHub pricing change | Variable | Run the gates locally only |
