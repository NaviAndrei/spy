# spy: Release Runbook

Related: [Charter section 6](../sdlc/project-charter.md#6-exit-gates) (release gate) · [Test plan](../sdlc/test-plan.md) · [Operations](operations.md) · [Changelog](../../CHANGELOG.md)

This runbook turns the release gate into steps. The owner runs every step. Nothing here is automated yet.

## 1. Version numbers

Milestones are named in the charter: v1.1 (hardening), v2.0 (multi-source HIDS) and v2.1 (local review screen). Git tags use Semantic Versioning, `vMAJOR.MINOR.PATCH`, from the git rules in the owner's global profile:

- `fix:` changes raise PATCH.
- `feat:` changes raise MINOR.
- A `BREAKING CHANGE:` raises MAJOR.

**Tags:** `v1.1.0` for M1 is released (2026-12-01, annotated tag on commit `ff3445d`, with a GitHub Release). `v2.0.0` for M2 and `v2.1.0` for M3 are planned. Two facts to keep true:

- `spy/__init__.py` holds the released version (`1.1.0` today). Changing it to the tag's version is part of the release commit (step 6).
- `v1.1.0` covers all work since the first commit, because no earlier release existed. Later tags cover the changes since the previous tag.

The M2 work ships as a train of pre-releases before `v2.0.0`; see section 11.

## 2. When to release

Start a release only when every item below is true:

- The milestone's Must requirements are all implemented, or a gap is accepted in writing (section 3). For v1.1 these were FR-11 to FR-15. v1.1.0 went out on 2026-12-01 with the sponsor waivers recorded in the [test plan](../sdlc/test-plan.md) and the [SRS](../sdlc/requirements-srs.md) (FR-14 plain-text fallback, FR-10 log rotation, NFR-16 coverage).
- The working tree is clean and matches `origin/main`.
- The change set is small enough to review: about 400 changed lines per change, from the charter's change rules.

## 3. Release gate, checked

The charter lists five checks. Record the result of each one in the release notes, with the date.

| Check | How to run it | State at v1.1.0 (2026-12-01) |
|---|---|---|
| All Must requirements pass their acceptance checks | Test plan section 8 and the SRS section 6 traceability table | Met with sponsor waivers, written in the test plan and the SRS (FR-14, FR-10, NFR-16) |
| CI green on the commit to tag | Actions tab, `ci` workflow, for that exact commit | The `ci` run for `ff3445d`, the tagged commit, concluded success |
| No open High finding from SAST, secret or dependency scans | `security` job in `ci.yml` for the tagged commit, plus any gitleaks or pip-audit output read by hand | Active since 2026-12-01, and part of the green `ci` run above. The job fails on Bandit medium and high findings, on any gitleaks finding, and on any known pip-audit vulnerability. A failing run is triaged before the release, and a finding is accepted only in writing. The `linux` job is also a blocking gate |
| Live smoke test recorded on the target laptop | [Test plan section 5](../sdlc/test-plan.md#5-manual-device-checklist), steps M1 to M11 | M1 to M11 sign-off recorded in the release commit `ff3445d` |
| Release tagged and `CHANGELOG.md` updated | Steps 6 and 7 below | Done: `## [1.1.0] - 2026-12-01` in the changelog, tag `v1.1.0` pushed |

If a check cannot be met, the release does not go out until the sponsor accepts that gap in writing. The sponsor is the owner, so the acceptance goes in the release notes, with the reason.

## 4. Local checks

Run these from the repository folder in PowerShell, with the `.venv` active or using its interpreter:

```powershell
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m pytest -rs
git status --short
```

Expected: ruff reports `All checks passed!`, pytest ends with `passed` and no failures, and `git status` prints nothing. A skipped test must be one named in the test plan's section 3. Any other skip is a defect.

## 5. Manual check on the laptop

Run [test plan section 5](../sdlc/test-plan.md#5-manual-device-checklist) on the laptop, with the release candidate installed. Write each step as passed, failed or not run. A failed step stops the release. A step that was not run is listed in the release notes, because the gate requires it.

## 6. Prepare the release commit

1. Rename the `## [Unreleased]` heading in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD`, and add a new empty `## [Unreleased]` above it with its three subheadings left empty.
2. Update the compare link at the bottom of `CHANGELOG.md` so it points at `vX.Y.Z...HEAD`.
3. Set `__version__` in `spy/__init__.py` to `X.Y.Z`.
4. Update the status columns in `docs/sdlc/requirements-srs.md` for the requirements the release delivers, and the test-plan gaps that are now closed.
5. Run the local checks in section 4 again.
6. Commit with a conventional message, for example `chore(release): Prepare 1.1.0`. The body says why the release is cut now. Do not add any AI attribution line. Use the owner's git identity, as the git rules require.

## 7. Publish

1. Pull first: `git pull --rebase origin main`.
2. Push the commit: `git push origin main`.
3. Wait for the `ci` workflow to finish green on that commit. Do not tag until it is green.
4. Create an annotated tag on the same commit:

   ```powershell
   git tag -a vX.Y.Z -m "spy X.Y.Z"
   ```

5. Push the tag: `git push origin vX.Y.Z`.
6. Publish the GitHub Release from the tag, using the changelog section for that version as the notes (plain text, no attribution line): `gh release create vX.Y.Z --verify-tag --title "spy X.Y.Z" --notes-file <file>`.

Pushing a tag is visible to anyone with access to the repository, and a published tag should not be moved. Confirm the commit before pushing it.

## 8. After the release

- Record the manual check results and the accepted gaps in the release notes.
- Update the charter's milestone table (section 5) if a target date has moved, and the feasibility document if its conditions changed.
- Start the next milestone's work on `main`, following the charter's change rules.

## 9. Fixing a released version

Do not delete or move a published tag. Fix forward:

1. Make the fix with a test that shows the defect first (test plan section 9).
2. Add an entry under `## [Unreleased]` in `CHANGELOG.md`.
3. Release a PATCH version (for example `v1.1.1`) by repeating sections 6 and 7.

## 10. Rollback

spy is run from source, so a rollback is a checkout of an older tag on the laptop: `git checkout vX.Y.Z`, then `python -m pip install --require-hashes -r requirements.lock` (the same locked install CI uses), then restart the watcher as [operations section 9](operations.md#9-upgrading-spy) describes. Whether an older version reads state or encrypted files written by a newer one has not been tested. After a rollback, run `status` and `test-email` before relying on the watcher.

## 11. Pre-releases for v2.0

M2 ships as a train of pre-releases so that each increment is tagged and can be tried before `v2.0.0`. The default engine stays the v1.1 one until `rc.1`; earlier pre-releases run the new engine only with `spy run --engine v2`.

| Tag | `__version__` | Cut after | Shows |
|---|---|---|---|
| `v2.0.0-alpha.1` | `2.0.0a1` | Sprint 3 | Input to a sealed, encrypted, emailed incident behind `--engine v2` |
| `v2.0.0-alpha.2` | `2.0.0a2` | Sprint 4 | Rules engine and `spy verify` |
| `v2.0.0-beta.1` | `2.0.0b1` | Sprint 5 | Session and device sensors, erase |
| `v2.0.0-rc.1` | `2.0.0rc1` | Sprint 7 | New engine as default, migration, breaking config change |
| `v2.0.0` | `2.0.0` | 2027-06-27 | Release gate in the M2 gate issue passed |

The tag uses the Semantic Versioning spelling and `__version__` uses the Python spelling of the same version. The dates and sprint numbers are plans, tracked in the M2 tracking issue.

### 11.1 Steps for alpha and beta tags

1. Confirm every issue in the sprint meets the [Definition of Done](../sdlc/project-charter.md#76-definition-of-done).
2. Run the local checks in section 4. A skip must be one the test plan names.
3. Set `__version__` in `spy/__init__.py` to the Python spelling, for example `2.0.0a1`.
4. Add `## [2.0.0-alpha.1] - YYYY-MM-DD` to `CHANGELOG.md` above the previous release, move the matching `[Unreleased]` entries into it, and add its link at the bottom.
5. Commit, for example `chore(release): Prepare 2.0.0-alpha.1`, then `git pull --rebase origin main` and `git push origin main`.
6. Wait for the `ci` workflow to be green on that commit. Do not tag before.
7. Create and push the annotated tag: `git tag -a v2.0.0-alpha.1 -m "spy 2.0.0-alpha.1"`, then `git push origin v2.0.0-alpha.1`.
8. Publish a GitHub pre-release with the changelog section as notes: `gh release create v2.0.0-alpha.1 --verify-tag --prerelease --title "spy 2.0.0-alpha.1" --notes-file <file>`. The `--prerelease` flag keeps it from becoming the Latest release, which stays `v1.1.0` until `v2.0.0`.

A pre-release does not need the full manual device checklist. Run the steps of test plan section 5 that the increment touches, and list the rest as not run in the release notes.

### 11.2 Release candidate and final

- `rc.1` follows steps 1 to 8 above and also runs the whole release gate in section 3, except the 4-week trial. The trial runs on the release candidate.
- `v2.0.0` follows sections 6 and 7 as for any release, after the gate in the M2 gate issue is passed, including the evidence table of non-functional requirements. Its GitHub Release is not marked as a pre-release.
- A defect found in a pre-release is fixed forward in the next pre-release. Do not move or delete a published tag (section 9).

### 11.3 Rolling back a pre-release

Each pre-release is opt-in until `rc.1`, so the default rollback is to stop using `--engine v2`. To go further, follow section 10 with `git checkout v1.1.0`. Whether a v2 data file left in place affects v1.1 has not been tested.
