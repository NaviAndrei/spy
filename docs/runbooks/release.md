# spy: Release Runbook

Related: [Charter section 6](../sdlc/project-charter.md#6-exit-gates) (release gate) · [Test plan](../sdlc/test-plan.md) · [Operations](operations.md) · [Changelog](../../CHANGELOG.md)

This runbook turns the release gate into steps. The owner runs every step. Nothing here is automated yet.

## 1. Version numbers

Milestones are named in the charter: v1.1 (hardening), v2.0 (multi-source HIDS) and v2.1 (local review screen). Git tags use Semantic Versioning, `vMAJOR.MINOR.PATCH`, from the git rules in the owner's global profile:

- `fix:` changes raise PATCH.
- `feat:` changes raise MINOR.
- A `BREAKING CHANGE:` raises MAJOR.

**Proposed tags:** `v1.1.0` for M1, `v2.0.0` for M2 and `v2.1.0` for M3. The owner confirms these before the first tag. Two facts to decide on:

- `spy/__init__.py` still says `__version__ = "0.1.0"`. Changing it to the tag's version is part of the release commit (step 6).
- No tag exists yet. The first tag covers all work since the first commit.

## 2. When to release

Start a release only when every item below is true:

- The milestone's Must requirements are all implemented. For v1.1 these are FR-11 to FR-15. As of 2026-12-01, FR-14 is partly implemented and FR-12 is not verified on the device, so **v1.1 is not ready yet** (see section 3).
- The working tree is clean and matches `origin/main`.
- The change set is small enough to review: about 400 changed lines per change, from the charter's change rules.

## 3. Release gate, checked

The charter lists five checks. Record the result of each one in the release notes, with the date.

| Check | How to run it | Current state (2026-12-01) |
|---|---|---|
| All Must requirements pass their acceptance checks | Test plan section 8 and the SRS section 6 traceability table | **Not met.** FR-14 is partly implemented; FR-12 on the device is unverified |
| CI green on the commit to tag | Actions tab, `ci` workflow, for that exact commit | Passed for `3e14c65`. Not checked for `3689536` |
| No open High finding from SAST, secret or dependency scans | `security` job in `ci.yml` for the tagged commit, plus any gitleaks or pip-audit output read by hand | Active since 2026-12-01. The job fails on Bandit medium and high findings, on any gitleaks finding, and on any known pip-audit vulnerability. A failing run is triaged before the release, and a finding is accepted only in writing. The `linux` job is also a blocking gate |
| Live smoke test recorded on the target laptop | [Test plan section 5](../sdlc/test-plan.md#5-manual-device-checklist), steps M1 to M11 | Not recorded for this release |
| Release tagged and `CHANGELOG.md` updated | Steps 6 and 7 below | Changelog has an Unreleased section; not yet renamed |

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

spy is run from source, so a rollback is a checkout of an older tag on the laptop: `git checkout vX.Y.Z`, then `python -m pip install -r requirements.txt`, then restart the watcher as [operations section 9](operations.md#9-upgrading-spy) describes. Whether an older version reads state or encrypted files written by a newer one has not been tested. After a rollback, run `status` and `test-email` before relying on the watcher.
